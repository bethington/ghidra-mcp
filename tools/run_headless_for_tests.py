#!/usr/bin/env python3
"""Run the headless server straight from this checkout's build output, for tests.

Nothing is deployed and nothing is installed: the server runs from a copy of ``build/``'s
(or ``target/``'s) output taken at start, plus the Ghidra installation's own jars, read in
place. The copy is what makes a running server independent of the checkout: a JVM loads
classes lazily, so a server run straight from ``build/`` throws ``NoClassDefFoundError``
the moment another build in the same worktree replaces the classes under it. Every directory
Ghidra would write to -- user settings, cache, temp, the Unix socket directory and the
project -- is put under one scratch directory, so the run touches neither the Ghidra
installation nor the user's Ghidra settings, and its socket does not land beside a real
instance's where the bridge would discover it.

    python -m tools.run_headless_for_tests start --ghidra-path F:/ghidra_12.2_PUBLIC \\
        --scratch C:/temp/t37 --port 18089 --import tests/fixtures/benchmark/Benchmark.dll
    python -m tools.run_headless_for_tests stop --scratch C:/temp/t37

``start`` builds nothing: run ``./gradlew buildExtension`` (or ``jar``) first. It needs
JAVA_HOME naming a JDK 25+ and refuses before launching otherwise. It prints
the base URL on stdout once ``/check_connection`` answers and the import has finished,
and records the process in ``<scratch>/server.json``. ``stop`` reads that record,
stops that one process -- asking it to exit through ``/exit_ghidra`` first, then
terminating it by the recorded pid -- and, once it has exited, removes the copy of the
build output it ran from (``<scratch>/plugin-snapshot``). It never looks a process up by name, and it refuses
a pid whose creation time no longer matches the record (the pid was reused). A ``start``
that fails after launching the JVM stops that process itself and prints the log's tail.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
MAIN_CLASS = "com.xebyte.headless.GhidraMCPHeadlessServer"
# The same four trees build.gradle puts on the compile classpath with fileTree.
GHIDRA_JAR_TREES = ("Framework", "Features", "Debug", "Processors")
STATE_FILE = "server.json"
# The server's private copy of the plugin's build output, under the scratch directory.
SNAPSHOT_DIR = "plugin-snapshot"
PROJECT_NAME = "headless_tests"
DEFAULT_PORT = 18089
READY_TIMEOUT_SECONDS = 180
IMPORT_TIMEOUT_SECONDS = 600
STOP_TIMEOUT_SECONDS = 60
MIN_JAVA_MAJOR = 25  # Ghidra 12.2
LOG_TAIL_LINES = 40


# ---------------------------------------------------------------- pure parts


def plugin_classpath(repo_root: Path) -> list[Path]:
    """The plugin's own classes: the newest built jar, else the compiled class directories.

    Raises FileNotFoundError naming the build command when neither backend has built.
    """
    jars = [p for d in ("build/libs", "target") for p in (repo_root / d).glob("GhidraMCP-*.jar")
            if not p.name.endswith(("-sources.jar", "-javadoc.jar"))]
    if jars:
        return [max(jars, key=lambda p: p.stat().st_mtime)]
    classes = repo_root / "build" / "classes" / "java" / "main"
    if classes.is_dir():
        resources = repo_root / "build" / "resources" / "main"
        return [classes] + ([resources] if resources.is_dir() else [])
    raise FileNotFoundError(
        "no build output under build/ or target/: run "
        "./gradlew buildExtension -PGHIDRA_INSTALL_DIR=<ghidra> first")


def ghidra_jars(ghidra_path: Path) -> list[Path]:
    """Every jar under Ghidra/{Framework,Features,Debug,Processors}, sorted for a stable order."""
    root = ghidra_path / "Ghidra"
    if not (root / "application.properties").is_file():
        raise FileNotFoundError(f"not a Ghidra installation (no Ghidra/application.properties): {ghidra_path}")
    jars: list[Path] = []
    for tree in GHIDRA_JAR_TREES:
        jars.extend(sorted((root / tree).rglob("*.jar")))
    return jars


def snapshot_plugin(entries: list[Path], scratch: Path) -> list[Path]:
    """Copy the plugin's build output into ``<scratch>/plugin-snapshot``; return the copies.

    The server runs from these copies, never from ``build/``: a rebuild in the checkout
    while the server is up would otherwise swap classes out from under a JVM that loads
    them lazily. Any earlier snapshot is replaced. Each entry goes into its own numbered
    directory (the class and resource directories are both called ``main``), and a copied
    jar is checked to be a whole archive, so one caught mid-write by a concurrent build is
    refused here rather than at the first class the server loads from it.
    """
    root = scratch / SNAPSHOT_DIR
    if root.exists():
        shutil.rmtree(root)
    copies: list[Path] = []
    for i, entry in enumerate(entries):
        target = root / str(i) / entry.name
        target.parent.mkdir(parents=True)
        if entry.is_dir():
            shutil.copytree(entry, target)
        else:
            shutil.copy2(entry, target)
            if target.suffix == ".jar":
                try:
                    with zipfile.ZipFile(target) as jar:
                        bad = jar.testzip()
                except zipfile.BadZipFile as e:
                    raise RuntimeError(f"{entry} is not a whole jar (a build still writing it?): {e}") from e
                if bad is not None:
                    raise RuntimeError(f"{entry} has a corrupt entry {bad} (a build still writing it?)")
        copies.append(target)
    return copies


def remove_snapshot(scratch: Path) -> None:
    """Delete the server's copy of the build output; only once its process has exited."""
    shutil.rmtree(scratch / SNAPSHOT_DIR, ignore_errors=True)


def classpath(repo_root: Path, ghidra_path: Path, scratch: Path) -> str:
    """A snapshot of the plugin first, then Ghidra in place, joined with the platform's separator.

    Ghidra's jars are referenced where they are: the installation is read-only to this
    tool and is not rebuilt underneath a running server.
    """
    plugin = snapshot_plugin(plugin_classpath(repo_root), scratch)
    return os.pathsep.join(str(p) for p in plugin + ghidra_jars(ghidra_path))


def scratch_dirs(scratch: Path) -> dict[str, Path]:
    """Where everything the server writes goes; all inside ``scratch``."""
    return {
        "settings": scratch / "ghidra-settings",
        "cache": scratch / "ghidra-cache",
        "temp": scratch / "ghidra-temp",
        "home": scratch / "home",
        "socket": scratch / "sock",
        "projects": scratch / "projects",
    }


def java_arguments(scratch: Path, port: int, bind: str = "127.0.0.1", heap: str = "2g") -> list[str]:
    """JVM options and server arguments, without the java binary or the classpath.

    ``application.settingsdir`` / ``cachedir`` / ``tempdir`` are Ghidra's own overrides
    (``utility.application.ApplicationUtilities``); without them a headless start writes
    its log and preferences into the user's real Ghidra settings directory. ``user.home``
    is moved too, so nothing that falls back to it (the user script directory) escapes.
    """
    d = scratch_dirs(scratch)
    return [
        f"-Xmx{heap}",
        "-Djava.awt.headless=true",
        f"-Dapplication.settingsdir={d['settings']}",
        f"-Dapplication.cachedir={d['cache']}",
        f"-Dapplication.tempdir={d['temp']}",
        f"-Djava.io.tmpdir={d['temp']}",
        f"-Duser.home={d['home']}",
        MAIN_CLASS,
        "--port", str(port),
        "--bind", bind,
    ]


# The settings `--server-env` may give the server: what a test may want to vary about the
# /mcp endpoint's behaviour. Deliberately excluded: everything that changes what the server
# ACCEPTS or where it reaches -- the auth token, allowed hosts/origins, bind address, file
# root, scripts, archive URL. An exposed or unauthenticated test server must not be one flag
# away, so those stay at their defaults whatever is asked.
SERVER_ENV_ALLOWED = frozenset({
    "GHIDRA_MCP_JSON_RESPONSE",
    "GHIDRA_MCP_STATELESS",
    "GHIDRA_MCP_LAZY",
    "GHIDRA_MCP_DEFAULT_GROUPS",
    "GHIDRA_MCP_TOOLS_PAGE_SIZE",
    "GHIDRA_MCP_REQUIRE_PROGRAM_SELECTORS",
    "GHIDRA_MCP_MAX_CONCURRENT_REQUESTS",
    "GHIDRA_MCP_MAX_TOTAL_REQUESTS",
})


class ServerEnvError(ValueError):
    """A --server-env value that is malformed or names a setting outside the allow-list."""


def parse_server_env(items: list[str] | None) -> dict[str, str]:
    """`NAME=VALUE` pairs into a dict, refusing a name outside SERVER_ENV_ALLOWED.

    Names are exact (case-sensitive, as the Java server reads them); the value is kept as
    given, empty and whitespace included, since how the server reads such a value is often
    the thing under test. A name given twice is refused rather than silently last-wins.
    """
    out: dict[str, str] = {}
    for item in items or []:
        name, sep, value = item.partition("=")
        if not sep or not name:
            raise ServerEnvError(f"--server-env {item!r}: expected NAME=VALUE")
        if name not in SERVER_ENV_ALLOWED:
            raise ServerEnvError(f"--server-env {name}: not allowed; allowed: "
                                 + ", ".join(sorted(SERVER_ENV_ALLOWED)))
        if name in out:
            raise ServerEnvError(f"--server-env {name}: given twice")
        out[name] = value
    return out


def server_environment(base: dict[str, str], scratch: Path,
                       server_env: dict[str, str] | None = None) -> dict[str, str]:
    """The caller's environment without any GHIDRA_MCP_* setting, plus a private socket dir.

    An inherited auth token, file root or bind address would change what the server
    accepts; the tests expect its defaults. XDG_RUNTIME_DIR is the first place
    McpHttpServer looks for its socket directory. `server_env` (from --server-env, already
    checked against SERVER_ENV_ALLOWED) is added back on top, checked again here so no
    caller can route around the allow-list.
    """
    env = {k: v for k, v in base.items() if not k.upper().startswith("GHIDRA_MCP_")}
    env["XDG_RUNTIME_DIR"] = str(scratch_dirs(scratch)["socket"])
    for name, value in (server_env or {}).items():
        if name not in SERVER_ENV_ALLOWED:
            raise ServerEnvError(f"{name} is not an allowed server setting")
        env[name] = value
    return env


def java_binary(java_home: str | None) -> str:
    """``$JAVA_HOME/bin/java`` when JAVA_HOME is set, else ``java`` on PATH."""
    if java_home:
        exe = "java.exe" if os.name == "nt" else "java"
        return str(Path(java_home) / "bin" / exe)
    return "java"


def java_major(version_output: str) -> int | None:
    """The major version from ``java -version`` output (``"25.0.5"`` -> 25, ``"1.8.0_402"`` -> 8)."""
    m = re.search(r'version "(\d+)(?:\.(\d+))?', version_output)
    if not m:
        return None
    major = int(m.group(1))
    return int(m.group(2) or 0) if major == 1 else major


class JavaError(RuntimeError):
    """No usable JDK: said before anything is launched."""


def checked_java(java_home: str | None, run=subprocess.run) -> str:
    """The java binary under JAVA_HOME, verified to be at least MIN_JAVA_MAJOR.

    JAVA_HOME is required rather than falling back to PATH: on the maintainer's machine
    PATH's java is 21, and Ghidra 12.2 fails to start on it with an error far from here.
    """
    if not java_home:
        raise JavaError(f"JAVA_HOME is not set; point it at a JDK {MIN_JAVA_MAJOR}+ "
                        "(Ghidra 12.2 needs Java 25)")
    java = java_binary(java_home)
    try:
        out = run([java, "-version"], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise JavaError(f"cannot run {java} -version: {e}") from e
    text = (out.stderr or "") + (out.stdout or "")
    major = java_major(text)
    if major is None:
        raise JavaError(f"cannot read a version from {java} -version: {text.strip()[:200]!r}")
    if major < MIN_JAVA_MAJOR:
        raise JavaError(f"{java} is Java {major}; Ghidra 12.2 needs {MIN_JAVA_MAJOR}+ (set JAVA_HOME)")
    return java


def log_tail(log_path: Path, lines: int = LOG_TAIL_LINES) -> str:
    """The last ``lines`` lines of the server log, or a note that there is none."""
    try:
        text = log_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return f"(no log at {log_path})"
    return "\n".join(text.splitlines()[-lines:])


def argfile_text(cp: str) -> str:
    """A java @argfile carrying the classpath, which overflows a Windows command line."""
    quoted = cp.replace("\\", "\\\\").replace('"', '\\"')
    return f'-cp "{quoted}"\n'


# ---------------------------------------------------------------- process handling


def _http(method: str, url: str, body: dict | None = None, timeout: float = 10.0) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"} if data else {})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex((host, port)) == 0


def process_created(pid: int) -> float | None:
    """The process's creation time as an opaque number, or None when it is not running."""
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wintypes.HANDLE
        handle = k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return None
        try:
            code = wintypes.DWORD()
            if not k32.GetExitCodeProcess(handle, ctypes.byref(code)) or code.value != 259:  # STILL_ACTIVE
                return None
            times = [wintypes.FILETIME() for _ in range(4)]
            if not k32.GetProcessTimes(handle, *[ctypes.byref(t) for t in times]):
                return None
            return float((times[0].dwHighDateTime << 32) | times[0].dwLowDateTime)
        finally:
            k32.CloseHandle(handle)
    stat = Path(f"/proc/{pid}/stat")
    if stat.exists():
        fields = stat.read_text().rsplit(")", 1)[1].split()
        # Z: a child that has exited but that its parent has not waited for yet.
        return None if fields[0] == "Z" else float(fields[19])
    try:
        os.kill(pid, 0)
    except OSError:
        return None
    return 0.0


def _terminate(pid: int) -> None:
    if os.name == "nt":
        import ctypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = k32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
        if handle:
            try:
                k32.TerminateProcess(handle, 1)
            finally:
                k32.CloseHandle(handle)
    else:
        import signal
        os.kill(pid, signal.SIGTERM)


def start(args: argparse.Namespace) -> int:
    try:
        server_env = parse_server_env(getattr(args, "server_env", None))
    except ServerEnvError as e:
        print(str(e), file=sys.stderr)
        return 2
    scratch = Path(args.scratch).resolve()
    state_path = scratch / STATE_FILE
    if state_path.exists():
        prior = json.loads(state_path.read_text())
        if process_created(prior["pid"]) == prior["created"]:
            print(f"already running: pid {prior['pid']} at {prior['url']}", file=sys.stderr)
            return 1
    if port_in_use(args.port):
        print(f"port {args.port} is already in use; pick another with --port", file=sys.stderr)
        return 1
    try:
        java = checked_java(os.environ.get("JAVA_HOME"))
    except JavaError as e:
        print(str(e), file=sys.stderr)
        return 1
    for d in scratch_dirs(scratch).values():
        d.mkdir(parents=True, exist_ok=True)

    cp = classpath(REPO_ROOT, Path(args.ghidra_path), scratch)
    argfile = scratch / "classpath.args"
    argfile.write_text(argfile_text(cp), encoding="utf-8")
    command = [java, f"@{argfile}", *java_arguments(scratch, args.port, heap=args.heap)]
    log_path = scratch / "server.log"
    flags = 0
    if os.name == "nt":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    with open(log_path, "ab") as log:
        proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                env=server_environment(dict(os.environ), scratch, server_env), cwd=str(scratch),
                                creationflags=flags, start_new_session=os.name != "nt")
    url = f"http://127.0.0.1:{args.port}"
    state = {"pid": proc.pid, "created": process_created(proc.pid), "url": url, "port": args.port,
             "log": str(log_path), "command": command, "server_env": server_env}
    state_path.write_text(json.dumps(state, indent=2))

    failure = provision(proc, url, scratch, args.imports or [])
    if failure is None:
        print(url)
        return 0
    # Never leave a half-started server behind: stop the one process this call launched.
    print(f"start failed: {failure}", file=sys.stderr)
    stop_recorded(scratch)
    print(f"--- last {LOG_TAIL_LINES} lines of {log_path} ---\n{log_tail(log_path)}", file=sys.stderr)
    return 1


def provision(proc, url: str, scratch: Path, imports: list[str], http=None,
              ready_timeout: float = READY_TIMEOUT_SECONDS, sleep=time.sleep) -> str | None:
    """Wait for the server, create the project, import each binary. None on success, else why not."""
    http = http or _http
    deadline = time.monotonic() + ready_timeout
    while True:
        if proc.poll() is not None:
            return f"server exited with {proc.returncode} before answering"
        try:
            info = http("GET", f"{url}/mcp/instance_info", timeout=2)
            if info.get("pid") == proc.pid:
                break
        except (urllib.error.URLError, OSError, ValueError):
            pass
        if time.monotonic() > deadline:
            return f"server did not answer within {ready_timeout:g}s"
        sleep(1)
    try:
        created = http("POST", f"{url}/create_project",
                       {"parentDir": str(scratch_dirs(scratch)["projects"]), "name": PROJECT_NAME}, timeout=60)
    except (urllib.error.URLError, OSError, ValueError) as e:
        return f"create_project failed: {e}"
    if not created.get("success"):
        return f"create_project failed: {created}"
    for binary in imports:
        try:
            imported = http("POST", f"{url}/import_file",
                            {"file_path": str(Path(binary).resolve()), "auto_analyze": True},
                            timeout=IMPORT_TIMEOUT_SECONDS)
        except (urllib.error.URLError, OSError, ValueError) as e:
            return f"import_file {binary} failed: {e}"
        if not imported.get("success", True) or "error" in imported:
            return f"import_file {binary} failed: {imported}"
        print(f"imported {binary}", file=sys.stderr)
    return None


def stop(args: argparse.Namespace) -> int:
    return stop_recorded(Path(args.scratch).resolve())


def stop_recorded(scratch: Path) -> int:
    """Stop the process recorded in ``scratch``: /exit_ghidra first, then its pid."""
    state_path = scratch / STATE_FILE
    if not state_path.exists():
        print(f"nothing recorded in {state_path}", file=sys.stderr)
        return 0
    state = json.loads(state_path.read_text())
    pid = state["pid"]
    if process_created(pid) != state["created"]:
        print(f"pid {pid} is not the process this tool started (gone, or reused); not touching it",
              file=sys.stderr)
        state_path.unlink()
        remove_snapshot(scratch)  # the process that ran from it is gone either way
        return 0
    try:
        info = _http("GET", f"{state['url']}/mcp/instance_info", timeout=5)
        if info.get("pid") == pid:
            _http("POST", f"{state['url']}/exit_ghidra", {}, timeout=60)
    except (urllib.error.URLError, OSError, ValueError):
        pass
    deadline = time.monotonic() + STOP_TIMEOUT_SECONDS
    while process_created(pid) == state["created"] and time.monotonic() < deadline:
        time.sleep(1)
    if process_created(pid) == state["created"]:
        print(f"pid {pid} did not exit after /exit_ghidra; terminating it", file=sys.stderr)
        _terminate(pid)
        time.sleep(2)
    if process_created(pid) == state["created"]:
        print(f"pid {pid} is still running", file=sys.stderr)
        return 1
    state_path.unlink()
    remove_snapshot(scratch)
    print(f"stopped pid {pid}; port {state['port']} in use: {port_in_use(state['port'])}", file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="action", required=True)
    s = sub.add_parser("start", help="launch the server, create a project, import binaries")
    s.add_argument("--ghidra-path", default=os.environ.get("GHIDRA_INSTALL_DIR"), required=False)
    s.add_argument("--scratch", required=True, help="directory for everything the server writes")
    s.add_argument("--port", type=int, default=DEFAULT_PORT)
    s.add_argument("--heap", default="2g")
    s.add_argument("--import", dest="imports", action="append", help="binary to import (repeatable)")
    s.add_argument("--server-env", dest="server_env", action="append", metavar="NAME=VALUE",
                   help="a GHIDRA_MCP_* setting for the server (repeatable); only "
                        + ", ".join(sorted(SERVER_ENV_ALLOWED)))
    t = sub.add_parser("stop", help="stop the process `start` recorded in --scratch")
    t.add_argument("--scratch", required=True)
    args = parser.parse_args(argv)
    if args.action == "start":
        if not args.ghidra_path:
            parser.error("--ghidra-path (or GHIDRA_INSTALL_DIR) is required")
        return start(args)
    return stop(args)


if __name__ == "__main__":
    sys.exit(main())
