# Native MCP in Ghidra (#114) — design

Status: draft for approval · Preview: 7.4 · Bridge removal: 8.0 ·
Issue: #114 · Date: 2026-12-17, revised 2026-12-18 after two design reviews ·
"Open before approval" was closed 2026-12-18; waiting for Ben to approve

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
  one pool shared by both transports, and tool bodies run on them. The
  headless server has 10.
- **Tool bodies are serialized by one lock.** `DirectThreadingStrategy` takes a
  single `ReentrantLock` for every `executeRead` and `executeWrite`, with a
  plain `lock()`: a waiter cannot be interrupted or timed out, and a call that
  hangs holds the lock until it returns. Any concurrency limit above 1 is a
  queue depth, not parallelism.
- **The cross-origin guard today** (`SecurityConfig.rejectCrossOriginRequest`,
  TCP only) accepts any loopback Origin and any loopback Host, and skips both
  checks when `GHIDRA_MCP_AUTH_TOKEN` is set. The Unix socket has no guard (a
  browser cannot open one).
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

The hand-written-protocol choice and the JDK server hold for what was tried.

### Second spike round (2026-12-18)

A rebuilt throwaway server (same shape: JDK HTTP server, virtual threads,
Gson, hand-written protocol, handshake versions only) and a JDK-only
Unix-socket prototype. Nothing here is product code.

**The `mcp` 2.3.0 client (the version the bridge pins).**

- Default mode (`auto`): it first sends `server/discover` at 2026-07-28 with
  no session. The spike answered "method not found" (-32601); the client
  then sent `initialize` asking for 2025-11-25 and carried on. So a server
  with no 2026-07-28 support is handled by this client without any setting.
- `legacy` mode: `initialize` directly, same result.
- In both: `tools/list`, a JSON `tools/call`, and a streamed `tools/call`
  whose five progress notifications arrived 1.00 s apart (at 1.0, 2.0, 3.0,
  4.0 and 5.0 s). The GET stream delivered a server-pushed
  `tools/list_changed`.
- Pinned to `2026-07-28` it skips the probe and fails on the first result,
  as expected of a handshake-only server. It also showed a spike bug the
  real server must not have: a request with no session id that is not
  `initialize` was answered instead of refused.

**A streamed Unix socket from Java, with no library.** `ServerSocketChannel`
and `SocketChannel` on `UnixDomainSocketAddress`, HTTP/1.1 with chunked
`text/event-stream`, server and client both Java:

| | Windows 11, JDK 25 | Linux (WSL2 Ubuntu), JDK 21 |
| --- | --- | --- |
| Five events one second apart on a POST response | 1.01 to 5.02 s | 1.03 to 5.03 s |
| Server push on a GET stream | 2.02 s | 2.01 s |
| A further event after 20 s of silence | 22.02 s | 22.02 s |
| Stream ends cleanly | yes | yes |

So the Java launcher can use the Unix socket on Windows, and the Python
bridge's TCP detour there is not needed. Not covered: the product's own
`UdsHttpServer`, which still buffers; this shows the platform allows the
rewrite, not that the rewrite is done.

**Real clients on the URL.** Each was given
`http://127.0.0.1:18114/mcp` through its own configuration.

| Client | What the server saw | Tool call |
| --- | --- | --- |
| Claude Code 2.1.311 (`--mcp-config`, `"type":"http"`) | `server/discover` at 2026-07-28, then `initialize` at 2025-11-25, the GET stream, `tools/list` | not reached: the CLI's own login had expired |
| Codex CLI 0.155.0 (`mcp_servers.x.url`) | `initialize` at 2025-06-18, the GET stream, `tools/list`, `DELETE` on exit | not reached: the CLI's model setting was refused by its provider |
| Cursor | not run: not installed on the test machine | |

Two things follow. Clients ask for different handshake versions (2025-06-18
and 2025-11-25 seen), so the server must serve each, not only the newest.
And Claude Code, like the SDK, probes 2026-07-28 first and falls back on a
plain "method not found", which is how the 7.4 server will answer it.

### What the evidence does not cover yet

- **Claude Desktop with a `url` entry: not run** (skipped by Ben,
  2026-12-18). The launcher is planned as required, on the evidence in the
  client table: vendor docs and one user report.
- **A tool call from a real client.** Claude Code and Codex CLI got as far as
  `tools/list`; neither made a call, for reasons on the client's side.
- **Cursor**, and the seven other URL clients in the table, are still from
  vendor docs.
- **The 2026-07-28 protocol** was not exercised and is not in 7.4.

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

**Read "Decided 2026-12-18" first.** This section was written before those
decisions and describes the full surface of the bridge. Where the two
differ, the decisions win: for 7.4 that means no facade or hybrid mode, no
SSE transport, and no 2026-07-28 protocol. The passages on those
three stay here as the description of what a later release would port.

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
  Since one lock serializes tool bodies (Constraints), that number is how many
  calls may wait, not how many run.
  Long-lived streams are excluded from the activity and slow-request
  accounting and are closed promptly on `stop()`. Streams end on the session's
  `DELETE` and carry a periodic SSE comment heartbeat, because a write is the
  only way the JDK server learns a client has gone (found in the spike).
- **The global lock becomes waitable.** `DirectThreadingStrategy` takes its
  lock with a bounded, interruptible wait (`tryLock` with a timeout or
  `lockInterruptibly`) instead of `lock()`, so a call queued behind a hung one
  can time out or be cancelled and free its slot. Without this the timeouts
  and cancellation below are not implementable: every later call would queue
  behind the stuck one and time out in turn. The plain routes get the same
  benefit. A call that times out while *running* still holds the lock until
  its body returns; that is today's behaviour through the bridge and is not
  fixed here.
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
  - 2026-07-28: the per-request protocol, including `server/discover`,
    `subscriptions/listen` and `resultType`. **Not in 7.4, on any
    transport** (decided 2026-12-18): the bridge serves it on stdio only and
    refuses it on stateful HTTP (finding 1), so the `/mcp` form has nothing
    to match. A client offering it is negotiated down to 2025-11-25.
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
  call forever. The error says which of two things happened, because the
  remedy differs: **timed out waiting** for the lock (another call holds it;
  the error names that call's tool and how long it has run) or **timed out
  running** (this call's own body is still going and still holds the lock).
  While a hung body holds the lock, `ping`, `tools/list` and cancellation
  still answer, since none of them takes it.
- **Sessions live outside `McpHttpServer`** (in `ServerManager` or another
  JVM-wide holder), so closing a tool window or Stop/Restart does not lose
  them. A Ghidra restart still does; the launcher covers that (below), and URL
  clients re-initialize on a 404 as the MCP specification requires.
- `serverInfo` carries the instance's pid, project and server kind.
- **Project check:** `/mcp?project=<name>` is checked against the instance's
  project at initialize (and on every request in the sessionless protocol) and
  fails closed on a mismatch — the check the bridge's `connect.py` does today.
  This is what stops a URL client from writing to whichever Ghidra holds 8089
  after a restart. Failing closed must not leave the user stuck: a second
  Ghidra binds 8090, and a config written for 8089 then fails every call. The
  mismatch error therefore names the project this instance holds and, when
  another local instance holds the requested one (found through the same
  socket scan the launcher uses), that instance's `/mcp` URL.

### What moves from the bridge

The bridge modules are the specification and their unit tests are the first
source of Java test cases. This inventory was made on 2026-12-18 by reading
all 22 modules (8,216 lines) and the `mcp` 2.3.0 SDK source they call. Tests
were matched to behaviours mostly by name, not by reading every assertion, and
nothing was executed; "untested" below means no test was found.

"Home" is where the behaviour lives natively: **server** (`/mcp` in Ghidra),
**launcher**, **both**, **gone** (it only existed because of the HTTP hop
between bridge and Ghidra), or **decide** (see "Found in the inventory").

Rough size, by where the Python lines go: about 5,300 to the server, about
1,950 to the launcher, about 950 gone. The launcher is not small: it inherits
discovery, connection selection, reconnect and the never-replay rules.

#### Protocol and capabilities

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| `serverInfo.name` is `ghidra-mcp`; no version is passed (most likely an empty string on the wire) | `server.py` | server |
| Handshake versions accepted: `2024-11-05`, `2025-03-26`, `2025-06-18`, `2025-11-25`. An unknown version gets a `2025-11-25` counter-offer, not an error. Per-request era: `2026-07-28` only | SDK (`mcp_types/version.py`) | server |
| Requests before `initialize` are refused with `-32602`, except `ping`; unknown method is `-32601` | SDK | server |
| `tools.listChanged` and `resources.listChanged` are advertised true in the handshake era (the SDK default is false while the bridge sends them) | `server.py` `_get_capabilities` | server |
| `prompts` is not advertised (none exist); `resources` is dropped when there are none; `resources.subscribe` is false when stateless | `server.py` `_adjust_capabilities` | server |
| Three behaviours switch on era: capability shape, notification targeting, and `resultType` on results | `server.py`, `state.py`, `protocol_safety.py` | server |
| A client becomes a `tools/list_changed` target the first time it calls `tools/list`, so a client that connected before Ghidra was up is still told when tools appear | `server.py` `_handle_list_tools`, `state.py` | server |
| `tools/list` paging: off by default; when on, name-sorted, cursor is the last name returned, a stale cursor continues instead of failing | `server.py`; `--tools-page-size` | server |
| `completion/complete` for resource-template arguments: `program`, `tree_id`, `name`, `pattern`; at most 40 values; errors return nothing (untested) | `resources.py` | server |
| A cancelled request gets no response and the session stays usable | SDK | server |

#### Tool list: names, schemas, annotations

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| Tool name: path without the leading slash, lower-cased, runs outside `[a-zA-Z0-9_-]` become `_`, at most 64 characters. `/debugger/status` is `debugger_status` | `validation.py`, `schema.py` | server |
| A name already taken gets `_2`, `_3`. With the debugger proxies on, Ghidra's own `/debugger/status` is listed as `debugger_status_2` | `validation.py` | see Drop list |
| Type map: `string`, `json`, `address` are strings; `integer`, `boolean`, `number`, `object`, `array`, `any`; unknown is string | `schema.py` | server |
| A parameter is required only if the schema says so and it has no default and no aliases; optional parameters are nullable with default null | `registry.py` | server |
| `@Param` descriptions reach the input schema | `registry.py` | server |
| Each alias is listed as its own optional parameter and folded onto the canonical name; the canonical wins when both are given | `registry.py` | server |
| A default on an aliased parameter is hidden from the schema and applied after folding | `registry.py` | server |
| Every POST tool without its own `dry_run` gains a `dry_run` boolean, sent as a query parameter only when true | `registry.py` | server |
| Annotations come from the schema's `read_only` / `destructive` flags, never from the HTTP method; an unclassified tool has none; `openWorldHint` is never set | `registry.py`, `config.py` | server |
| No tool declares an output schema or returns `structuredContent` | `registry.py`, `static_tools.py` | server |
| Tool descriptions pass through unchanged | `registry.py` | server |
| A tool that fails to register is skipped and reported; the rest load | `registry.py` | server |

#### Tool call path

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| An argument the schema does not name is dropped silently (untested) | SDK (`extra=ignore`) | see Drop list |
| A required parameter that has aliases is enforced in the handler: "Missing required parameter(s): …" | `registry.py` | server |
| Address arguments: `0xHEX` is lower-cased, `space:0xHEX` loses the `0x`, nothing else is touched and `0x` is never added (a function named `add` must not become `0xadd`) | `validation.py` `sanitize_address` | server |
| Null and empty-string arguments are removed before dispatch, unless the parameter declares `allow_empty` | `registry.py` | server |
| Strict program selectors: with `GHIDRA_MCP_REQUIRE_PROGRAM_SELECTORS=1` (exactly `1`) a call to a tool with a `program` parameter that omits it is refused | `registry.py`, `state.py` | server |
| `batch_set_comments`: both comment lists are accepted as a JSON string, a list, one object, or an address-to-text map (untested) | `dispatch.py` | server |
| `timeout` / `timeout_seconds` arguments are capped at 1800 before they reach the tool (untested) | `dispatch.py` | server |
| A successful result is the tool's JSON body as one text block | `registry.py` | server |
| A body with a non-blank `error`, `success: false` or `status: "rejected"` becomes `isError`; a top-level list, plain text, or an `error` nested in one item of a bulk result does not | `dispatch.py` `failure_message` | server |
| Error text is `error — message — suggestion`, else the last 1500 characters of `console_output`, else `status` | `dispatch.py` | server |
| Any exception keeps its message; the client sees `Error executing tool <name>: <message>` | `server.py`, SDK prefix | server |
| After a successful write the invalidation hook runs before the result is sent | `registry.py`, `facade.py` | server |

#### Tool groups, modes and management tools

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| Lazy loading is the default: only `listing`, `function`, `program` are listed. Order of precedence: flag, `GHIDRA_MCP_LAZY`, default | `state.py`, `cli.py` | server |
| `--default-groups` replaces the default set; names are not validated | `cli.py` | server |
| Loaded groups, lazy mode, expose mode and page size are **per process**, so on an HTTP bridge one client's `load_tool_group` changes every client's list | `state.py` | server, per session (a change) |
| `tools/list_changed` is sent after `connect_instance`, after a load or unload that changed something, when the background connect succeeds, and after a reconnect | `registry.py`, `static_tools.py`, `dispatch.py` | server sends, launcher relays and adds its own on an instance switch |
| `list_tool_groups`: groups with counts, loaded and default flags, description, tool names | `static_tools.py` | server |
| `load_tool_group`: named group or `all` (the two answers have different keys); already loaded is not an error; unknown group lists the available ones | `static_tools.py` | server |
| `unload_tool_group`: a default group is refused | `static_tools.py` | server |
| `check_tools`: per name `callable`, `not_loaded` with the fix, `not_found`, or `unknown` when nothing is connected | `static_tools.py` | server |
| `search_tools`: 3 points for a name hit, 1 for a category or description hit, default limit 15, description cut at 160 characters | `static_tools.py` | server |
| `import_file`: a hand-written tool that replaces the server's own, with no `dry_run` and no `program` | `static_tools.py` | server, as the one tool |
| `import_file` then polls analysis every 5 s for up to 30 minutes and sends a log message when it finishes | `static_tools.py` | server |
| Expose modes: `full` (default), `facade` (only the five `ghidra_*` tools, lazy forced on), `hybrid`; an unknown mode kills the process with a traceback | `facade.py`, `cli.py` | server |

#### Facade

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| In facade mode a connect caches the schema, lists no tools and sends no `tools/list_changed` | `registry.py` | server |
| `ghidra_status`: connection, project, instance count, tool count, categories, mode, workflow hint (untested) | `facade.py` | both |
| `ghidra_connect`: as `connect_instance`, with a facade note (untested) | `facade.py` | launcher |
| `ghidra_search`: as `search_tools` but splits on `_` and `-`, default 10, maximum 50, optional category filter, no status fields | `facade.py` | server |
| `ghidra_describe`: schema, required parameters, an example, and the HTTP endpoint and method | `facade.py` | server |
| `ghidra_call`: rejects unknown and missing parameters, then runs the same path as a listed tool | `facade.py` | server |
| Name resolution in `ghidra_call`: exact, case-insensitive, a 20-entry alias map, sanitised, closest match, then first substring match; the resolved tool is executed (untested) | `facade.py` | see Drop list |
| `ghidra_call` dispatches `import_file`, any `debugger_*` and any `oracle_*` name before looking at the catalog | `facade.py` | see Drop list |
| Facade `import_file` refuses `dry_run=true` so a preview can never become a real import | `facade.py` | server |
| The five facade tools carry no read-only or destructive annotations (untested) | `facade.py` | see Drop list |

#### Limits, timeouts, concurrency, progress

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| A JSON-RPC response over 8 MiB (measured as serialised bytes) is replaced: `tools/call` gets an `isError` result that says the operation may already have completed; any other method gets `-32603` | `protocol_safety.py` | server; the launcher bounds what it buffers too |
| The oversized result carries `resultType: "complete"` only in the 2026-07-28 era | `protocol_safety.py` | server |
| Per-tool deadline: 30 s default, with a table of 22 longer ones (1800 s for the two script runners, 300 s for `import_file`, 75 s for `get_functions` so it outlives the 60 s decompile cap) | `config.py`, `dispatch.py` | server; the launcher's relay timeout must be longer |
| The deadline scales for batches: 38 s per variable rename, 8 s per comment, capped at 600 s | `dispatch.py` | server |
| A caller's `timeout` extends the deadline to that value plus 15 s | `dispatch.py` | server |
| At most `GHIDRA_MCP_MAX_CONCURRENT_REQUESTS` (default 4) calls run at once, **per bridge process** | `state.py`, `config.py` | server, where it becomes one limit across all clients |
| A request cancelled while queued never runs; one cancelled while running is abandoned, not undone | `state.py` | both |
| With a `progressToken`, a progress notification every 5 s: elapsed seconds, no total, "`<tool>` still running" | `registry.py` | server |

#### Resources

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| `resources/list` has one entry, `ghidra://programs`; it never fails (an unreachable Ghidra is reported in the body) and carries the URI contract | `resources.py` | server |
| Seven templates: program `index`, `functions` (2000 rows, then `truncated`), `changes`; function by address (Markdown), by name (a redirect document); function search (200 hits); decompile tree (Markdown, never fails) | `resources.py` | server |
| Canonical function URI: program fully percent-encoded, address keeps its colon, lower-case hex without `0x` | `resources.py` | server |
| The `changes` resource publishes the change token and four caveats that describe bridge transports | `resources.py` | server, caveats rewritten |
| A failed read of the other templates is an error, with the same text rules as a tool error | `resources.py`, `dispatch.py` | server |
| Function bundle Markdown: header, unresolved-return-type warning, decompiled code, plate comment, inline comments, parameters and notable locals (auto-named locals counted, not listed; 80-row cap), labels, references, call context, callers, callees, xrefs, disassembly, stated truncation, canonical URI footer. Half of these sections are untested | `render.py` | server |
| Decompile tree Markdown: headline, status, freshness rule, configuration, reading guidance; list form as a table | `render.py` | server |
| Every read records the URI as known to that client | `resources.py`, `subscriptions.py` | server |

#### Notifications, subscriptions, invalidation

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| `resources/updated` goes to every handshake-era client that has **read or subscribed to** that exact URI; a URI nobody knows produces nothing | `subscriptions.py`, `state.py` | server |
| `resources/subscribe` accepts any string; refused when stateless and for a 2026-07-28 session. `unsubscribe` keeps read interest, so updates continue | `subscriptions.py` | see Drop list |
| A notification caused by a call rides that call's own response stream, ahead of the result; other clients get it on their standalone stream | `subscriptions.py` | server |
| A failed send removes that client's whole interest entry (untested) | `subscriptions.py` | server |
| 2026-07-28: `subscriptions/listen` streams, their filtering and their lifetime are entirely the SDK's; the bridge only publishes three event types to a bus | SDK, `state.py` | server, written from scratch |
| Write invalidation by tier, for 119 write endpoints: none (28), the one function (18), the function and up to 64 callers (14), users of a type (19, in the background), everything known for the program (40) | `invalidation.py` | server |
| Renames also invalidate the by-name URIs and send `list_changed`; open, close, switch and import invalidate `ghidra://programs`; tree writes refresh the tree URI | `invalidation.py` | server |
| The set is cut to URIs some client knows; over 64 it collapses to one `list_changed` | `invalidation.py` | server |
| The program is the call's `program` argument as typed, never the resolved program | `invalidation.py` | see Drop list |
| A test fails if any write-annotated `@McpTool` has no tier | `tests/unit/test_invalidation_tiers.py` | server, as an annotation attribute |
| A failed write invalidates nothing; invalidation can never fail a write | `invalidation.py` | server |
| Out-of-band edits are found by polling each known program's change token every 1.5 s, 10 s after four quiet cycles; a changed token invalidates everything known for the program. Mostly untested | `change_poller.py` | server, replaced by a listener |
| Token format `<saved>:<open epoch>:<modification number>`, compared whole | `change_poller.py`, `ChangeTokenService` | server, unchanged |

#### HTTP transport and security

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| Three transports: stdio, Streamable HTTP at `/mcp`, and the deprecated SSE pair `/sse` + `/messages/` | `cli.py`, SDK | launcher, server; SSE: see Drop list |
| Stateful Streamable HTTP: a request with no `mcp-session-id` is refused with 400 unless it is a single `initialize`; the sniff stops at 256 KiB | `cli.py` `TransportEdgeGuard` | server |
| A handshake the transport rejects leaves no session behind | `cli.py` | server |
| A bare `OPTIONS` gets 204 with an `Allow` header and creates no session | `cli.py` | server |
| Transport status codes: 404 unknown session, 406 wrong `Accept`, 415 or 400 wrong content type, 409 second GET stream, 405 other methods, 413 over a 4 MiB request body | SDK | server |
| Sessions idle for 30 minutes are dropped; at most 10,000 sessions; no resumability | SDK defaults | server |
| `--json-response`: one JSON body per POST, which silently drops every in-response notification and progress | `cli.py`, SDK | server |
| `--stateless-http`: no session id, no subscriptions, session guard off | `cli.py`, SDK | server |
| Host and Origin checks on a loopback bind: loopback names with a port, `http` origins only; 421 and 403 | SDK | server |
| Host and Origin checks on any other bind: a list built from the bind host or the machine's names plus `GHIDRA_MCP_ALLOWED_HOSTS`, with and without a port, `http` and `https`; CORS is derived from the same list | `cli.py` | server |
| `GHIDRA_MCP_DISABLE_REBIND_PROTECTION=1` turns the check off for a wildcard bind | `cli.py` | see Drop list |
| `GHIDRA_MCP_INBOUND_TOKEN`: bearer token on every non-OPTIONS request, constant-time compare, 401 with a JSON-RPC body | `cli.py` | gone; `GHIDRA_MCP_AUTH_TOKEN` is the one token |
| `GHIDRA_MCP_AUTH_TOKEN` on a non-loopback bind is also required inbound, 401 with a plain-text body | `cli.py` | server |
| An exposed bind with no token starts anyway, with a warning | `cli.py` | server already refuses this |

#### Launcher: discovery, connection, reconnect

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| Socket directories searched, in order: `$XDG_RUNTIME_DIR/ghidra-mcp`, `/run/user/<uid>/ghidra-mcp`, `$TMPDIR/ghidra-mcp-<user>`, the macOS `/var/folders` and `/private/var/folders` globs, `/tmp/ghidra-mcp-<user>`, `%TEMP%\ghidra-mcp-<user>`, and on Windows every `<drive>:\tmp\ghidra-mcp-<user>` | `transport.py` | launcher |
| Each `*-<pid>.sock` is an instance; a socket whose process is dead is **deleted** | `discovery.py`, `validation.py` | launcher |
| Process liveness uses `OpenProcess` on Windows, never `kill(pid, 0)` | `validation.py` | launcher |
| Each instance is asked `/mcp/instance_info` (5 s); one that does not answer is still listed | `discovery.py` | launcher |
| Ports 8089 to 8104 are probed **concurrently**, 1 s each, lowest port first in the results (a serial scan took 15 s behind a dropping firewall) | `discovery.py` | launcher |
| The auth token is sent on discovery probes as well as calls | `transport.py`, `discovery.py` | launcher |
| A URL is used only if it is `http`, loopback and has an explicit port | `validation.py` | launcher |
| Startup with no project: one socket connects; several stay disconnected and say to choose, with no TCP fallback; none tries `GHIDRA_MCP_URL` or 8089 **without a project check** | `static_tools.py` | launcher |
| Startup with `--project`: exact name, exactly one match across both transports, otherwise stay disconnected | `discovery.py`, `static_tools.py` | launcher |
| `GHIDRA_MCP_PIN_URL` (`1`, `true`, `yes`; not `on`) ignores local sockets | `discovery.py` | launcher |
| A server whose schema has no tools is not ready yet | `static_tools.py` | launcher |
| Not connected at startup: serve anyway, retry every 15 s, send `tools/list_changed` on success | `static_tools.py`, `cli.py` | launcher |
| `list_instances`: each instance with `connected`; the program roster is cut to a count and 25 names (a 626-program project made it 90 KB) | `static_tools.py` | launcher |
| `connect_instance`: exact project name, else first case-insensitive substring; answer has transport, project, counts, loaded groups and a note | `connect.py` | launcher |
| A URL not found by project is asked for its project first and refused on a mismatch, with five distinct refusal texts | `connect.py` | both |
| Sockets with other projects exist: refuse rather than fall back to a port | `connect.py` | launcher |
| A failed connect leaves the previous connection in place | `connect.py` | launcher |
| A request that was **not sent** is retried after rediscovery, up to 3 times | `dispatch.py` | launcher |
| A request whose outcome is unknown is never retried, and the error says the write may have been applied | `dispatch.py`, `transport.py` | launcher |
| A POST that reached the server is never retried | `dispatch.py` | launcher: never replay a `tools/call` |
| Reconnect keeps the groups the client loaded | `dispatch.py` | launcher replays |
| A reconnect never overrides an explicit instance switch; a queued request stays with the instance it was admitted against | `state.py`, `dispatch.py` | launcher |

#### Process, configuration, logging

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| Flags: `--transport`, `--mcp-host`, `--mcp-port` (8000), `--lazy`, `--no-lazy`, `--default-groups`, `--expose`, `--tools-page-size`, `--json-response`, `--stateless-http`, `--project` | `cli.py` | launcher forwards; the bind flags are gone |
| Environment: `GHIDRA_MCP_URL`, `_PIN_URL`, `_PROJECT`, `_AUTH_TOKEN`, `_LAZY`, `_EXPOSE`, `_MAX_CONCURRENT_REQUESTS`, `_REQUIRE_PROGRAM_SELECTORS`, `_ALLOWED_HOSTS`, `_DISABLE_REBIND_PROTECTION`, `_INBOUND_TOKEN`, `_LOG_LEVEL`, and `GHIDRA_DEBUGGER_URL`, `GHIDRA_DEBUGGER_TOOLS` | several | split as the rows above say |
| Truthy spellings differ per variable (`_LAZY` takes word forms, `_REQUIRE_PROGRAM_SELECTORS` only `1`, `_PIN_URL` not `on`) | `state.py`, `discovery.py` | one rule natively |
| Logs go to stderr; stdout carries only protocol on stdio | `config.py` | launcher |
| Bad arguments exit with code 2 | `cli.py` | launcher |
| Entry points `bridge-mcp-ghidra` and `python -m bridge_mcp_ghidra` are in existing client configs | `pyproject.toml` | gone; the 8.0 notes map each to its replacement |

#### Debugger proxies

| Behaviour | Bridge today | Home |
| --- | --- | --- |
| 22 tools, registered only with an explicit loopback `GHIDRA_DEBUGGER_URL` or a truthy `GHIDRA_DEBUGGER_TOOLS`; every call re-checks that the URL is loopback | `debugger.py` | see Debugger tools |
| Failures are returned as text and are **not** `isError`, unlike every Ghidra tool (untested) | `debugger.py` | see Debugger tools |
| `debugger_attach` then sends every open program's image base to the debugger server (`/debugger/sync_modules`) | `debugger.py` | see Debugger tools |

#### Gone with the HTTP hop

The schema fetch and its parsing defaults; the GET query and POST body split
and the `str()` rendering of query values; one connection per request; GET
retry on 5xx; `HTTP <status>:` errors; the 8 MiB cap on the backend response
(the cap on the MCP response replaces it); Python-on-Windows routing around
its missing `AF_UNIX` (to be confirmed for the Java launcher, see Open before
approval); the legacy `"name @ address"` row parser; import-time registration
and the package's flat re-exports.

### What the Python SDK does that the bridge never shows

Each of these is absent from the bridge's code and must be written in Java:
JSON-RPC framing and error envelopes; the handshake and version negotiation;
`ping`; the init gate; `server/discover`; `subscriptions/listen` and its
per-stream filtering; `resultType` on 2026-07-28 results; input-schema
generation and argument coercion; request cancellation; the whole Streamable
HTTP transport (session ids, the GET stream, DELETE, the status codes and
limits in the table above); newline-delimited stdio framing; Host, Origin and
content-type enforcement.

The bridge also reaches into several private SDK attributes and replaces two
SDK methods (`add_tool`, `get_capabilities`), pinned by `tests/unit/test_mcp_sdk_contract.py`. That file is the
best single list of where the bridge's behaviour differs from stock SDK
behaviour.

### Found in the inventory: decide, do not port blindly

Each is checked against the source unless marked "as read".

1. **The 2026-07-28 protocol does not work over the bridge's stateful HTTP
   today.** `TransportEdgeGuard` refuses any request without `mcp-session-id`
   that is not `initialize`, and that protocol has no session id. It works
   over stdio and with `--stateless-http`. So there is no bridge behaviour to
   match for 2026-07-28 over `/mcp`, and the corpus cannot record one; the
   native server defines it.
2. **Unknown arguments** are dropped silently by a listed tool and rejected by
   `ghidra_call`. Pick one.
3. **`ghidra_call` executes a near match.** A misspelt name resolves by
   closest match or first substring and runs, writes included, with only a log
   line. Seven of the alias map's targets no longer exist
   (`decompile_function`, `get_function_callers`, `get_function_callees`,
   `list_imports`, `list_exports`, `list_segments`, `list_methods`), so those
   eight aliases already fall through to fuzzy matching.
4. **`ghidra_call` reaches the debugger proxies without the opt-in**, and
   shadows Ghidra's own same-named debugger tools; `oracle_*` imports a module
   that does not exist.
5. **Facade tools have no annotations**, so a client that gates on
   `readOnlyHint` prompts for `ghidra_search` and `ghidra_describe`.
6. **`import_file` never invalidates resources**: the hand-written tool
   bypasses the hook, and it blocks the server's own tool, which would.
7. **Unsubscribing does not stop updates**, and reading a resource is enough
   to receive them. Deliberate today; say so in the corpus or change it.
8. **A 2026-07-28 listener can miss updates** (as read): write invalidation is
   filtered by what handshake-era clients have read, and the poller runs only
   while such a client exists.
9. **Invalidation keys on the `program` argument as typed.** A write that
   relies on the current program invalidates nothing targeted, and a bare name
   and a full path produce different URIs for one program. The native server
   has the resolved program and should use it.
10. **A save invalidates everything known for the program** one poll later,
    although saves are tier "none". A listener must decide this on purpose.
11. **Poller notifications may be addressed to a finished request** (as read;
    affects Streamable HTTP only).
12. **Results differ by one byte class today:** GET bodies are returned as
    received, POST bodies are stripped. A byte-exact corpus will see it.
13. **Startup matches a project exactly; `connect_instance` also accepts a
    substring.** The no-project startup fallback checks no project at all.
14. **The launcher would delete files** (stale sockets) during discovery, as
    the bridge does.
15. **Tool names change when the proxies go:** `debugger_status_2` becomes
    `debugger_status`. Client allow-lists that name the suffixed form break.
16. **Two homes for one limit:** the concurrency cap and every per-process
    setting were per client in practice (one stdio bridge each) and become
    shared in one JVM unless made per session.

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
  them, so the same query parameters are read **on every request**. Expose
  mode, lazy loading, default groups and page size are configuration, not
  state, so a URL client keeps its own choice exactly as a bridge process
  does today. The server does all the filtering in both eras.
- The one piece of real state is the set of groups loaded with
  `load_tool_group` after startup. The launcher keeps that set as a list of
  names and sends it as a `groups=` parameter on each request; it never
  filters a tool list itself. A sessionless **URL** client has nowhere to keep
  it, so `load_tool_group` there answers with an error that says to put the
  group in the URL's `default-groups`, rather than reporting a load that the
  next request forgets. This is a listed, accepted difference from the bridge.
- **Security settings are never URL parameters.** Nothing in the URL can turn
  sessions or guards off; `stateless`/`json-response` are server-side settings
  only.
- In facade mode the launcher answers `ghidra_status` and `ghidra_connect`
  itself, since it owns instance selection; facade spans the two processes
  exactly there and nowhere else.

### Client side: `ghidra-mcp-stdio.jar` (the launcher)

- A dependency-free Java program shipped in the extension zip (not a small
  one: see the launcher table under "What moves from the bridge"),
  **compiled for Java 17** so an older `java` still runs it.
- **Tools > GhidraMCP > Copy MCP client config** writes a ready-made client
  entry to the clipboard. The entry's command is **a wrapper script, not
  `java`**: neither path a client config would otherwise hold is stable.
  JDK install paths are version-stamped (`jdk-25.0.5.8-hotspot`), so a JDK
  patch update would break a config holding `java.home`; and Ghidra's user
  settings directory is itself named per Ghidra release, so it is no home for
  the jar.
  - On every start Ghidra writes `ghidra-mcp-stdio.jar` and a wrapper
    (`ghidra-mcp-stdio.cmd` on Windows, `ghidra-mcp-stdio` elsewhere) to one
    unversioned per-user directory, `~/.ghidra-mcp/`. The wrapper holds the
    current `java.home` and jar path and nothing else.
  - The client config names only the wrapper, so Ghidra and JDK upgrades
    repair it on the next Ghidra start with no client edit.
  - The directory is outside AppData on purpose: Claude Desktop on Windows is
    an MSIX package with a virtualized AppData.
  - Two Ghidra versions installed side by side write the same wrapper; the
    last one started wins, which is safe because the launcher holds no tool
    logic and discovers instances itself.
  - The menu item also shows the `/mcp` URL for URL clients, always with
    `?project=<this project>` so the project check is on by default.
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
    messages; for the sessionless protocol, the list of loaded group names it
    forwards as `groups=` (above).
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
- What "exact allow-list" means, since today's guard is looser (Constraints):
  - A request with **no Origin header** passes; that is every non-browser
    client.
  - A request with an Origin must match an entry of
    `GHIDRA_MCP_ALLOWED_ORIGINS` (scheme, host and port). The default list and
    whether MCP Inspector's origin is in it are open (below): Inspector's port
    is the user's choice, so no fixed default covers it.
  - The Host check stays as it is.
  - **With a token set** the Origin check is skipped, as today: a bearer
    header is not attached by a browser on its own, so the token is the
    control. Preflight still answers.
  - The stricter rule applies to `/mcp` only. The plain routes keep today's
    guard, since changing them is out of scope (Non-goals).
- The copied config never contains the token. Where the client can read one
  from the environment (`bearer_token_env_var`, `${env:…}` in headers) the
  entry references `GHIDRA_MCP_AUTH_TOKEN`; otherwise it carries a placeholder
  and the dialog says so. The launcher reads the variable itself.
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
- Drop or port the 28 of 55 `tests/unit/` files that import the bridge.
- Cut over the six `tools/` files that reach into it: `setup/spawn.py`
  (spawn command list), `setup/version_bump.py` (stamps the bridge version),
  `release_evidence.py` (fingerprints `python/bridge_mcp_ghidra`),
  `gen_readme_api_reference.py` (imports the static tool names),
  `mcp_http.py` (imports the bridge's key names), `setup/ghidra.py` (looks
  for the wheel).
- **Split the offline HTTP tier (`tests/offline/`); do not retire it whole.**
  It does three jobs and only one goes with the bridge:
  - the tests that run the real bridge end to end against the fake are
    deleted;
  - the replay plugin stays: it runs the read-only integration file with no
    Ghidra installed (55 pass), which is about the plain HTTP routes this
    design keeps;
  - the fake gains a `/mcp` that replays recorded exchanges and becomes the
    launcher's test server, so stdio framing, discovery, reconnect and the
    project check are tested in CI without a Ghidra. Its rule holds: it
    routes, validates and replays, and never computes an answer.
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
   has two homes. #636 is **not** on the gate: until it lands, the Java side
   reads the same environment variable names directly through one small
   class, which #636 later replaces. The 7.4 preview ships that way. `CORE_GROUPS` moves next to the `category` annotation, and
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
  bridge first, so it records today's behaviour, not the new code's. One
  exception: the bridge refuses 2026-07-28 traffic on stateful Streamable HTTP
  (finding 1), so those cases are recorded over stdio and the HTTP form is
  specified here, not recorded.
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
- **Lock behaviour**, in the same tier: with one tool body blocked on a latch,
  a second call times out *waiting* and says so, a cancelled waiter frees its
  slot, and `ping` and `tools/list` answer throughout.
- **Launcher against the fake `/mcp`** (offline, no Ghidra): framing,
  discovery order and pinning, reconnect and replay, the project check.
- **Upgrade check for the wrapper:** point a client at the wrapper, then
  change the JDK path and the Ghidra version under it; after one Ghidra start
  the unchanged client config works.
- The gate: the full corpus against the bridge, native `/mcp` over HTTP, and
  the launcher over stdio (Unix socket and TCP). All must match, or each
  difference is reviewed and accepted in the corpus.
- Restart checks: close the owning tool window, Stop/Restart the server, and
  restart Ghidra mid-session; a stdio client continues with its groups
  loaded, a URL client re-initializes.
- Live check on both servers, with Claude Code and Claude Desktop configured
  through "Copy MCP client config" only, on a machine with **no Python and no
  suitable `java` on PATH**. On Windows this includes the MSIX build of
  Claude Desktop reading `~/.ghidra-mcp/`.

### PR order

Each step names what proves it is finished, so it can be reviewed and split.

0. Close "Open before approval" (no product code).
   *Done when* every item there is struck through or answered in this doc.
1. Conformance client rewrite and corpus extension.
   *Done when* every new case passes against the frozen bridge, and each
   "untested" row and "as read" finding in the inventory is either pinned by
   a case or struck from the doc as wrong.
2. Unix socket streaming; `/mcp` executor and stream accounting; the waitable
   global lock.
   *Done when* a streamed response and a server-pushed message arrive in real
   time over the Unix socket and TCP on Windows and Linux, the lock tests in
   Verification pass, and the plain routes' existing suites are unchanged.
3. `/mcp` protocol layer, session store, security rules, project check.
   *Done when* the `/mcp` real-Ghidra classes in Verification pass in CI and
   an unmodified `mcp` 2.x client completes `initialize`, `tools/list` and
   `tools/call` in each protocol era this doc commits to.
4. Behaviour parity, one PR per group of the inventory table.
   *Done when*, for that group, its corpus cases match between the bridge and
   native `/mcp` or each difference is on the drop list. The step is finished
   when no group is left.
5. Launcher and "Copy MCP client config". → **7.4 preview release.**
   *Done when* the full corpus matches through the launcher on the Unix
   socket and TCP, the restart checks pass, and the live check on a machine
   with no Python passes.
6. Bridge removal, the cleanup above, and doc moves. → **8.0.**
   *Done when* the preview has been out one release cycle with its reports
   triaged, and no file in the repository imports `bridge_mcp_ghidra`.

The debugger port and the Maven removal run separately and land whenever they
are ready.

### How this is planned

This doc covers four streams: the preview (steps 0 to 5), the removal and
cleanup (step 6), the Maven removal and the debugger port. **Only steps 0 to 5
are planned now.** The removal plan is written after preview feedback, since
that feedback decides what the removal must replace; the other two streams
are independent and get their own plans when someone picks them up.

## Open before approval

Work that decides whether the plan and the 7.4 date are real. None of it is
product code. **The plan is not written until this section is closed:** each
item below can change what the plan contains, so a plan written first is
written twice.

1. **Finish the spike.** Results are under "Second spike round".
   - ~~The `mcp` 2.x client.~~ **Done 2026-12-18:** 2.3.0 works in its
     default and legacy modes and falls back from 2026-07-28 unaided.
   - ~~A streaming Unix socket from Java, on Windows and Linux.~~ **Done
     2026-12-18:** works on both.
   - ~~Claude Code pointed at the spike's URL.~~ **Done 2026-12-18** up to
     `tools/list`, with Codex CLI as a second client. Cursor was not run.
   - **Claude Desktop with a `url` entry: skipped** (decided by Ben,
     2026-12-18). The launcher stays in the plan as required. If someone
     later shows that a `url` entry works, the launcher becomes optional
     for that client; nothing else in the design changes.
2. ~~Complete the "What moves from the bridge" table.~~ **Done 2026-12-18**;
   see that section. What it leaves open: the tests were matched by name, so
   each "untested" row and each "as read" finding is confirmed by running the
   bridge when the conformance corpus is extended (PR 1), not before.
3. ~~Write the drop list.~~ **Done 2026-12-18**; see "Drop list". Rows
   marked "my call" stand unless Ben changes them.
4. ~~Confirm the Java launcher can open a Unix socket on Windows.~~ **Done
   2026-12-18:** it can, so the Python bridge's TCP detour and its
   pid-matching enrichment are not ported.
5. ~~Specify the 2026-07-28 protocol over `/mcp`, or leave it out of 7.4.~~
   **Decided 2026-12-18:** left out of 7.4 on every transport; see the
   decisions below.
6. ~~Clean the branch.~~ **Done 2026-12-18** in commit `952a2c4d`, which
   restored the three scripts that `2b1b51db` had rewritten with
   whitespace-only changes.

### Decided 2026-12-18 (decided by Ben)

Each was put to Ben as a question with a recommendation. Where his answer
differs from the recommendation, the entry says so.

**Scope:**

- **The launcher keeps instance switching.** `list_instances`,
  `connect_instance` and the rules that keep a queued request on the instance
  it was admitted against are all ported. The recommendation was a launcher
  that connects to one project only; Ben chose parity. The launcher stays the
  largest piece of the preview.
- **Facade and hybrid expose modes are not in 7.4.** The preview serves full
  mode only, and its notes ask who uses the other two. They are ported before
  8.0 only if someone answers; otherwise they go with the bridge. Findings 3,
  4 and 5 are in the facade and wait on that outcome.
- **The old SSE transport is dropped.** It goes on the drop list and ends with
  the bridge in 8.0.
- **Non-loopback binds are allowed only with a token.** `/mcp` refuses to
  listen beyond loopback unless `GHIDRA_MCP_AUTH_TOKEN` is set, and
  `GHIDRA_MCP_ALLOWED_HOSTS` carries over. The bridge's opt-out that allows a
  non-loopback bind without a token is not ported.
- **7.4 has no 2026-07-28 protocol, on any transport.** It serves the four
  handshake versions over `/mcp` and through the launcher, and a client that
  offers 2026-07-28 is negotiated down to 2025-11-25. Serving it on stdio
  alone would make the launcher translate it into handshake-era HTTP, which
  is new work in the largest piece. Both forms are specified and added in a
  later release. A client that uses 2026-07-28 over the bridge's stdio today
  loses it in the preview; that goes on the drop list. **Not checked:** that
  protocol has no `initialize`, so whether a given client falls back to a
  handshake version when `server/discover` is refused depends on the client.
  The `mcp` 2.x experiment in "Open before approval" item 1 measures it.
- **One preview, after step 5.** It covers every client, Claude Desktop
  included. The two-step preview is not taken.

**Behaviour that changes for a client (each goes on the drop list):**

- **Unknown arguments are rejected** (finding 2). A call to a listed tool
  with an argument the tool does not have fails with an error that names the
  argument and the valid ones. Known `@Param` aliases still pass.
- **Subscriptions follow the spec** (finding 7). Updates go only to clients
  that subscribed and stop on unsubscribe. Reading a resource no longer
  subscribes.
- **The launcher never deletes a file** (finding 14). It skips a socket that
  nothing answers on. The Ghidra extension removes its own stale sockets when
  it starts.
- **Tool names lose the `_2` suffix** (finding 15). `debugger_status_2`
  becomes `debugger_status` with no alias; the 7.4 notes list the renamed
  tools.

**Limits and defaults:**

- **The concurrency cap is per session, with a server total** (finding 16).
  Each session keeps the cap it has today, and a server-wide total bounds the
  queue. Tool bodies still run one at a time behind the global lock, so this
  sets queue depth and fairness, not speed.
- **`GHIDRA_MCP_ALLOWED_ORIGINS` defaults to empty.** A browser client such as
  MCP Inspector needs a token or an explicit entry.

**The other findings** (1, 6, and 8 to 13) each have a row in the drop
list, marked "my call". Those marked "as read" are confirmed when the corpus
is extended in step 1.

## Drop list

Every way native `/mcp` and the launcher differ from the bridge on purpose.
A difference found in step 4 that is not here is a bug until it is added
here and accepted. "Ben" means decided by Ben on the date given; "my call"
is the author's and stands unless Ben changes it. Finding numbers refer to
"Found in the inventory".

### Not in 7.4; decided after the preview

The bridge still ships beside the preview, so anyone who needs these keeps
using it until 8.0.

| Behaviour | In 7.4 | What decides it | Accepted |
| --- | --- | --- | --- |
| `facade` and `hybrid` expose modes, and the five `ghidra_*` tools | Not served; an `expose` value other than `full` is refused with an error that says so | Ported before 8.0 if a preview user reports needing them; otherwise removed with the bridge | Ben, 2026-12-18 |
| Facade findings: fuzzy execution in `ghidra_call` (3), its reach into the debugger proxies and `oracle_*` (4), no annotations on the facade tools (5) | Do not arise | Fixed, not ported, if the facade is ported: exact names only, no debugger shortcut, annotations present (my call) | Ben for the deferral |
| The 2026-07-28 protocol (`server/discover`, `subscriptions/listen`, `resultType`), on stdio and HTTP | Not served; the server offers 2025-11-25 | Specified and added in a later release. How a client that speaks only this version falls back is not measured yet | Ben, 2026-12-18 |
| A 2026-07-28 listener missing updates (8) | Does not arise | Designed out when that protocol is specified | follows from the row above |

### Removed, with no native replacement

| Behaviour in the bridge | Native | Who is affected | Accepted |
| --- | --- | --- | --- |
| The SSE transport (`--transport sse`, `/sse` and `/messages/`) | None; Streamable HTTP and stdio only | A client configured for SSE; Cline and Gemini CLI fall into it when the config omits the HTTP type | Ben, 2026-12-18 |
| A non-loopback bind with no token, and `GHIDRA_MCP_DISABLE_REBIND_PROTECTION` | Refused at startup; a token is required, and `GHIDRA_MCP_ALLOWED_HOSTS` carries over | Anyone running the bridge open on a LAN or in a container without a token | Ben, 2026-12-18 |
| `GHIDRA_MCP_INBOUND_TOKEN`, a second token for the bridge's own listener | None; `GHIDRA_MCP_AUTH_TOKEN` is the one token | Setups that gave the bridge and Ghidra different tokens | my call |
| The bridge's own HTTP listener: `--transport streamable-http`, `--mcp-host`, `--mcp-port` (8000) | None; Ghidra serves `/mcp` on its own port, and the launcher speaks stdio only | Clients pointed at port 8000 | my call |
| Entry points `bridge-mcp-ghidra` and `python -m bridge_mcp_ghidra`, and the `ghidra-mcp-bridge` wheel | Removed in 8.0; the notes map each to a launcher or URL configuration | Every existing client configuration | Ben (bridge removal) |
| The eight debugger proxies whose names clash with `DebuggerService` | Ghidra's own tools of the same name | Users of an external debugger server | Ben |
| The five other proxies named under "Debugger tools" (`continue`, `step_into`, `step_over`, `resolve_ordinal`, `read_args`), and `GHIDRA_DEBUGGER_URL` / `GHIDRA_DEBUGGER_TOOLS` | None | Same | my call |
| Attach, detach, non-stopping tracing and watchpoints through MCP | None until the separate debugger port lands; possibly absent in 8.0 | Same | Ben |
| A debugger proxy failure returned as plain text, not `isError` | Goes with the proxies; native debugger tools report errors as every tool does | Clients that parsed the text | my call |
| The launcher deleting stale socket files during discovery (14) | The launcher deletes nothing; Ghidra removes its own stale sockets at startup | Nobody directly; a dead socket stays on disk until the next Ghidra start | Ben, 2026-12-18 |

### Kept, but behaves differently

| Behaviour in the bridge | Native | Who notices | Accepted |
| --- | --- | --- | --- |
| An argument the tool does not have is dropped silently (2) | The call fails, naming the argument and the valid ones; `@Param` aliases still pass | A client or prompt that sends extra or misspelt arguments | Ben, 2026-12-18 |
| Reading a resource starts updates, and unsubscribing does not stop them (7) | Updates go only to subscribers and stop on unsubscribe | A client that relied on updates without subscribing | Ben, 2026-12-18 |
| A clashing tool name gets `_2` (`debugger_status_2`) (15) | The plain name, with no alias; the 7.4 notes list the renamed tools | Client allow-lists naming the suffixed form | Ben, 2026-12-18 |
| The concurrency cap is per bridge process, so per client (16) | Per session, plus a server-wide total | A client that opens several sessions, or many clients at once, can be refused sooner | Ben, 2026-12-18 |
| Modes are process flags, one bridge per client | Per-session settings chosen at initialize: URL query parameters, or launcher flags that the launcher forwards | Anyone moving a bridge command line to a URL | my call |
| `--json-response` and `--stateless-http` are client-side flags | Server-side settings only, never URL parameters | A URL client cannot turn sessions off for itself | my call |
| Truthy spellings differ per environment variable | One rule for all | A value such as `on` that one variable ignored now counts | my call |
| `import_file` never invalidates resources (6) | It does | Subscribers get an update they did not get before | my call |
| Invalidation uses the `program` argument as typed (9) | It uses the resolved program, so a write to the current program invalidates, and a bare name and a full path are one resource | Subscribers get updates they were missing; URIs for one program stop differing | my call |
| A save invalidates everything known for the program, one poll later (10) | Kept as it is, and pinned by a corpus case as deliberate | Nobody | my call |
| GET results are returned as received and POST results stripped (12) | One rule: the text the service produced, unstripped. The corpus compares after trimming trailing whitespace | A byte-exact consumer of POST-backed tools | my call |
| Startup matches a project exactly; `connect_instance` also takes a substring (13) | One rule in both places: exact, then a unique substring; an ambiguous name is an error listing the candidates | A startup that failed on a partial name now connects; an ambiguous `connect_instance` now errors | my call |
| Poller notifications may be addressed to a finished request (11, as read) | Sent on the session's stream, never on a finished request | Nobody, if the reading is right; confirmed in step 1 | my call |
| Errors that begin `HTTP <status>:`, and a GET retried once on a 5xx | No HTTP hop, so neither exists; a tool failure is a tool error with the service's message | Clients or prompts matching the old error text | my call |
| The 8 MiB cap applied to the backend response | The same cap, applied to the MCP response | A result between the two measures may pass or fail differently | my call |

### Not a difference, listed so nobody looks for it

The rest of "Gone with the HTTP hop" (the schema fetch, the GET query and
POST body split, one connection per request, the legacy row parser,
import-time registration, the package's re-exports) has no behaviour a client
can see. It disappears without an entry here.

## Left to the builder

- How the launcher speaks HTTP over the Unix socket (the JDK's HTTP client does
  not support UDS; a minimal HTTP/1.1 client over `SocketChannel`).
- Package layout, and whether the launcher is a separate module or a second
  jar from the same build.
- How cancellation reaches a running tool body (most service methods are not
  interruptible; at minimum the response is dropped and the slot freed, as the
  bridge does).
- How the wrapper is replaced safely while a client is running the old one
  (write to a temporary name, then rename).
- Splitting step 4 into reviewable PRs.
