# Architecture

How the pieces of ghidra-mcp fit together, checked against the code on `dev`
(2026-12-18). For the tool inventory, see `tests/endpoints.json`; for how to
build and test, see [AGENTS.md](../AGENTS.md).

## Overview

ghidra-mcp lets an AI agent drive Ghidra. A Java extension runs inside Ghidra
(or as a standalone headless server) and serves Ghidra's analysis as HTTP
endpoints. A Python package, the bridge, speaks the Model Context Protocol to
the agent and turns each MCP tool call into an HTTP request to that server.

## Project Context

- **Repo**: <https://github.com/bethington/ghidra-mcp>, default branch `dev`
  (branch from it and target it; the release flow is in `CONTRIBUTING.md`).
- **Languages**: Java (Ghidra extension and headless server, package
  `com.xebyte`) and Python (MCP bridge, package `bridge_mcp_ghidra`).
- **Targets**: Ghidra 12.2 and Java 25 (`ghidra.version` and
  `maven.compiler.release` in `pom.xml`); Python 3.10+ (`pyproject.toml`).
- **Version**: one number, `<version>` in `pom.xml`; `build.gradle` reads it from
  there and `python -m tools.setup bump-version` rewrites every copy.

## Components

```mermaid
flowchart LR
    agent["AI agent / MCP client"]
    subgraph bridge["Python bridge (python/bridge_mcp_ghidra)"]
        cli["cli: stdio, streamable-http, sse"]
        reg["registry + schema: tools from /mcp/schema"]
        static["static_tools + debugger proxies"]
        disp["dispatch + transport: UDS or TCP"]
    end
    subgraph java["Java server (src/main/java/com/xebyte)"]
        http["McpHttpServer: one per server, UDS + TCP"]
        scan["AnnotationScanner: @McpTool routes + /mcp/schema"]
        svc["*Service classes (CoreServices + server extras)"]
        prov["ProjectProgramProvider: program cache"]
    end
    ghidra["Ghidra API: Program, Listing, Decompiler"]
    agent <-- MCP --> cli
    cli --> reg
    cli --> static
    reg --> disp
    static --> disp
    disp <-- "HTTP JSON over ghidra-PID.sock or 127.0.0.1:8089" --> http
    http --> scan --> svc --> prov --> ghidra
```

**Java side** (`src/main/java/com/xebyte/`):

- **`core/McpHttpServer.java`**: the one HTTP server for every transport: a Unix
  socket (`ghidra-<pid>.sock`) and TCP (port 8089 by default; the GUI falls back
  through the next 15 ports). It owns the identity routes `/mcp/schema`,
  `/mcp/instance_info`, `/mcp/health` and `/check_connection`, which are the
  same on both servers apart from `server_kind`. When `GHIDRA_MCP_AUTH_TOKEN` is
  set, every route except `/mcp/health` and `/check_connection` (`AUTH_EXEMPT` in
  `McpHttpServer.java`) goes through bearer auth; a non-loopback bind without a
  token is refused.
- **`GhidraMCPPlugin.java`** (GUI): builds the GUI service set and hands its
  scanner to `ServerManager`, the JVM-wide singleton that owns the GUI's
  `McpHttpServer` across every tool window. Menu: Tools > GhidraMCP > Start /
  Stop / Restart Server, Server Status. UDS and TCP are both on by default (Tool
  Options).
- **`headless/GhidraMCPHeadlessServer.java`**: the same services without a GUI.
  The Unix socket always runs; TCP only when asked (`--port`, `--bind`,
  `GHIDRA_MCP_BIND_ADDRESS`). Docker runs this (`docker/`).
- **`core/AnnotationScanner.java`**: finds every `@McpTool` / `@Param` method on
  the services it is given, registers the HTTP route, and generates
  `/mcp/schema`. Each server builds its own scanner, so which server serves a
  tool is decided by which service list it is on.
- **Services** (`core/*Service.java`, about 30k lines). `CoreServices.build`
  constructs the 17 shared ones (listing, comment, symbol/label, function,
  override, xref/call graph, data type, documentation hash, analysis,
  malware/security, program/script, emulation, function bundle, type reference,
  change token, partition, decompile tree) once, for the plugin, the headless
  server and the offline tests. Both servers add `ProjectLifecycleService`,
  `VersionControlService`, `ServerLifecycleService` and
  `DocumentationApplyService`; the GUI adds `DebuggerService` (TraceRmi),
  `PromptPolicyService` and `GuiToolService`; headless adds
  `HeadlessManagementService`, which carries only the project lifecycle (create,
  open, close, delete and list projects). GZF/GAR export, import, archive and
  restore are `ProjectLifecycleService`, on both servers.
- **Program model**: `ProjectProgramProvider` is the abstract base that
  `FrontEndProgramProvider` (GUI; adds the CodeBrowser layer, opens with
  `okToUpgrade=false`) and `HeadlessProgramProvider` (`okToUpgrade=true`)
  extend. It is a path-keyed LRU cache over the project
  (`GHIDRA_MCP_MAX_CACHED_PROGRAMS`, default 8, minimum 2) that opens a program
  the first time any endpoint names it. `ProjectProgramProvider.match` is the
  one name resolver (exact path, exact name, then a unique substring).
- **Threading**: services take a `ProgramProvider` and a `ThreadingStrategy` by
  constructor. Both servers use `DirectThreadingStrategy` (one global lock, no
  event-thread hop): tool bodies run on the request thread, and reads and writes
  go through `executeRead` / `executeWrite`. Code that drives windows calls
  `SwingUtilities.invokeAndWait` or Ghidra's `Swing.runNow` itself, as
  `GuiToolService`, `Workbench` and `DebuggerService` do.

**Python side** (`python/bridge_mcp_ghidra/`, shipped as the `ghidra-mcp-bridge`
wheel with the `bridge-mcp-ghidra` console script):

- `cli` parses flags and starts the MCP server (`server`) on stdio,
  streamable-http or sse.
- `discovery` finds running instances over Unix sockets and TCP; `connect`
  holds `connect_instance`'s body; `transport` and `dispatch` make the HTTP
  calls (timeouts, reconnection).
- `registry` and `schema` fetch `/mcp/schema` and register one MCP tool per
  endpoint, grouped into lazily loaded tool groups (`listing`, `function` and
  `program` load by default); `validation` checks inputs.
- `static_tools` holds the bridge-only management tools (`list_instances`,
  `connect_instance`, tool-group control, `check_tools`, `search_tools`,
  `import_file`); `debugger` holds opt-in proxies to an external debugger server
  (off unless `GHIDRA_DEBUGGER_URL` is set to a loopback URL or
  `GHIDRA_DEBUGGER_TOOLS` is truthy; `GHIDRA_DEBUGGER_TOOLS=0` wins over a URL).
  The proxy refuses non-loopback URLs, so forward a remote server's port; the
  host platform plays no part.
- `resources`, `subscriptions`, `invalidation` and `change_poller` expose
  functions as MCP resources and tell clients when a write changes them;
  `facade` offers a small fixed tool set for clients that cannot take a large
  dynamic one; `render` and `protocol_safety` shape and cap responses.
- Mutable runtime state lives in `state.py`, and cross-module calls are
  module-qualified (`transport.do_request`, `dispatch.dispatch_get`), so each
  function has one canonical mock-patch target.

**Outside this repo**: the Python debugger server and the `fun-doc`
documentation pipeline moved to `d2-game-exe` on 2026-08-11. Both still use this
server's HTTP API (the debugger through the bridge proxies), so a change to a
route or to the response envelope can break them with no CI run here to catch
it.

## Data flow

1. The agent calls an MCP tool on the bridge (stdio by default).
2. On startup or `connect_instance`, the bridge discovers a server (Unix
   sockets first, then TCP; `GHIDRA_MCP_URL` names one explicitly and
   `GHIDRA_MCP_PIN_URL` stops discovery from overriding it), fetches
   `/mcp/schema` and registers the tools.
3. A tool call becomes a GET (query parameters) or POST (JSON body) on the
   matching route. `AnnotationScanner` resolves each `@Param` from its declared
   source and falls back to the other, so `program` in a POST body is honoured.
4. The service resolves the program through `ProjectProgramProvider`, takes the
   global lock through the threading strategy, and runs Ghidra API calls; writes
   happen inside a Ghidra transaction.
5. The service returns JSON (`Response`); the bridge passes it back to the agent
   as the tool result.

## Key design decisions

- **Annotations are the registry.** An endpoint is a `@McpTool` method; the
  scanner, the schema, the bridge's tool list and the catalog's `servers` field
  all derive from it. There is no hand-written route table or bridge stub per
  tool. `tests/endpoints.json` is the committed snapshot, and
  `EndpointsJsonParityTest` fails when it drifts.
- **One service set, one program model, two servers.** GUI and headless share
  `CoreServices` and `ProjectProgramProvider`; differences are deliberate and
  recorded per endpoint, never hand-flagged.
- **The bridge is thin and dynamic.** It learns tools from `/mcp/schema` at
  connect time, so adding an endpoint needs no bridge change. Bridge-side tools
  exist only for multi-call orchestration and instance management.
- **Conventions are enforced in the tool layer.** Naming tools route through
  `NamingConventions`; see [docs/agents/conventions.md](agents/conventions.md).
- **Loopback by default.** Servers bind `127.0.0.1`; exposing one needs a bearer
  token. The debugger proxies refuse non-loopback URLs.
- **Decompiler output is stamped.** Every response with decompiled C carries
  `language_id` and `variant`, because a wrong language variant gives plausible,
  wrong pseudocode; see [docs/agents/gotchas.md](agents/gotchas.md).
