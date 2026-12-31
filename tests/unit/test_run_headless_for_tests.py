"""Pure parts of tools/run_headless_for_tests.py: classpath, JVM arguments, environment."""

import json
import os
import time
import zipfile
from pathlib import Path

import pytest

from tools import run_headless_for_tests as rh


def _touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"")
    return path


def _jar(path: Path, entries: dict[str, bytes] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as z:
        for name, data in (entries or {"com/xebyte/A.class": b"v1"}).items():
            z.writestr(name, data)
    return path


@pytest.fixture
def ghidra(tmp_path):
    root = tmp_path / "ghidra"
    _touch(root / "Ghidra" / "application.properties")
    for rel in ("Framework/Generic/lib/Generic.jar", "Framework/Utility/lib/Utility.jar",
                "Features/Base/lib/Base.jar", "Debug/Debugger/lib/Debugger.jar",
                "Processors/x86/lib/x86.jar"):
        _touch(root / "Ghidra" / rel)
    # Outside the four trees, and a source zip inside one: neither belongs on the classpath.
    _touch(root / "Ghidra" / "Extensions" / "Other" / "lib" / "Other.jar")
    _touch(root / "Ghidra" / "Framework" / "Utility" / "lib" / "Utility-src.zip")
    return root


def test_ghidra_jars_come_from_the_four_trees_build_gradle_uses(ghidra):
    jars = rh.ghidra_jars(ghidra)
    names = [p.name for p in jars]
    assert names == ["Generic.jar", "Utility.jar", "Base.jar", "Debugger.jar", "x86.jar"]


def test_ghidra_jars_refuses_a_directory_that_is_not_an_installation(tmp_path):
    with pytest.raises(FileNotFoundError, match="application.properties"):
        rh.ghidra_jars(tmp_path)


def test_plugin_classpath_prefers_the_newest_built_jar(tmp_path):
    older = _touch(tmp_path / "target" / "GhidraMCP-7.1.0.jar")
    newer = _touch(tmp_path / "build" / "libs" / "GhidraMCP-7.2.0.jar")
    _touch(tmp_path / "build" / "libs" / "GhidraMCP-7.2.0-sources.jar")
    os.utime(older, (time.time() - 100, time.time() - 100))
    _touch(tmp_path / "build" / "classes" / "java" / "main" / "x.class")
    assert rh.plugin_classpath(tmp_path) == [newer]


def test_plugin_classpath_falls_back_to_compiled_classes(tmp_path):
    _touch(tmp_path / "build" / "classes" / "java" / "main" / "x.class")
    _touch(tmp_path / "build" / "resources" / "main" / "r.properties")
    assert rh.plugin_classpath(tmp_path) == [
        tmp_path / "build" / "classes" / "java" / "main",
        tmp_path / "build" / "resources" / "main",
    ]


def test_plugin_classpath_names_the_build_command_when_nothing_is_built(tmp_path):
    with pytest.raises(FileNotFoundError, match="gradlew buildExtension"):
        rh.plugin_classpath(tmp_path)


def test_classpath_puts_a_snapshot_of_the_plugin_first_and_ghidra_in_place(tmp_path, ghidra):
    repo, scratch = tmp_path / "repo", tmp_path / "scratch"
    jar = _jar(repo / "build" / "libs" / "GhidraMCP-7.2.0.jar")
    parts = [Path(p) for p in rh.classpath(repo, ghidra, scratch).split(os.pathsep)]
    assert parts[0].is_relative_to(scratch / rh.SNAPSHOT_DIR)
    assert parts[0].name == jar.name and parts[0].read_bytes() == jar.read_bytes()
    assert not any(p.is_relative_to(repo) for p in parts), "nothing may be read from the checkout"
    assert parts[1:] == rh.ghidra_jars(ghidra)  # the installation is referenced, not copied
    assert len(parts) == 6


def test_classpath_snapshots_compiled_class_and_resource_directories(tmp_path, ghidra):
    repo, scratch = tmp_path / "repo", tmp_path / "scratch"
    (repo / "build" / "classes" / "java" / "main" / "com").mkdir(parents=True)
    (repo / "build" / "classes" / "java" / "main" / "com" / "A.class").write_bytes(b"v1")
    _touch(repo / "build" / "resources" / "main" / "r.properties")
    parts = [Path(p) for p in rh.classpath(repo, ghidra, scratch).split(os.pathsep)][:2]
    assert all(p.is_relative_to(scratch / rh.SNAPSHOT_DIR) for p in parts)
    assert parts[0] != parts[1], "both directories are called main; they must not share a copy"
    assert (parts[0] / "com" / "A.class").read_bytes() == b"v1"
    assert (parts[1] / "r.properties").is_file()


def test_a_rebuild_after_start_does_not_reach_the_snapshot(tmp_path):
    """The failure this exists for: another build replacing classes under a running server."""
    classes = tmp_path / "repo" / "build" / "classes" / "java" / "main"
    (classes / "com").mkdir(parents=True)
    (classes / "com" / "A.class").write_bytes(b"v1")
    (classes / "com" / "B.class").write_bytes(b"v1")
    [copy] = rh.snapshot_plugin([classes], tmp_path / "scratch")
    (classes / "com" / "A.class").write_bytes(b"v2")  # recompiled
    (classes / "com" / "B.class").unlink()  # a clean build deletes before it writes
    assert (copy / "com" / "A.class").read_bytes() == b"v1"
    assert (copy / "com" / "B.class").read_bytes() == b"v1"


def test_a_new_snapshot_replaces_the_previous_one(tmp_path):
    scratch = tmp_path / "scratch"
    stale = scratch / rh.SNAPSHOT_DIR / "0" / "Old.jar"
    _touch(stale)
    [copy] = rh.snapshot_plugin([_jar(tmp_path / "GhidraMCP-7.2.0.jar")], scratch)
    assert not stale.exists()
    assert copy == scratch / rh.SNAPSHOT_DIR / "0" / "GhidraMCP-7.2.0.jar"


def test_a_jar_caught_mid_write_is_refused(tmp_path):
    whole = _jar(tmp_path / "whole.jar", {"com/xebyte/A.class": b"x" * 4096})
    torn = tmp_path / "GhidraMCP-7.2.0.jar"
    torn.write_bytes(whole.read_bytes()[:-30])  # no complete central directory
    with pytest.raises(RuntimeError, match="not a whole jar"):
        rh.snapshot_plugin([torn], tmp_path / "scratch")


def test_java_arguments_keep_every_ghidra_write_inside_scratch(tmp_path):
    args = rh.java_arguments(tmp_path, 18089)
    props = dict(a[2:].split("=", 1) for a in args if a.startswith("-D") and "=" in a)
    for key in ("application.settingsdir", "application.cachedir", "application.tempdir",
                "java.io.tmpdir", "user.home"):
        assert Path(props[key]).is_relative_to(tmp_path), key
    main = args.index(rh.MAIN_CLASS)
    assert all(a.startswith("-") for a in args[:main]), "JVM options must precede the main class"
    assert args[main + 1:] == ["--port", "18089", "--bind", "127.0.0.1"]


def test_server_environment_drops_inherited_settings_and_pins_the_socket_dir(tmp_path):
    env = rh.server_environment({
        "PATH": "p", "GHIDRA_MCP_AUTH_TOKEN": "secret", "ghidra_mcp_file_root": "x",
        "GHIDRA_INSTALL_DIR": "g", "XDG_RUNTIME_DIR": "/run/user/1"}, tmp_path)
    assert env == {"PATH": "p", "GHIDRA_INSTALL_DIR": "g",
                   "XDG_RUNTIME_DIR": str(tmp_path / "sock")}


def test_server_env_adds_allowed_settings_back_on_top_of_the_stripped_environment(tmp_path):
    server_env = rh.parse_server_env(["GHIDRA_MCP_STATELESS=1", "GHIDRA_MCP_JSON_RESPONSE= on "])
    env = rh.server_environment({"PATH": "p", "GHIDRA_MCP_STATELESS": "0", "GHIDRA_MCP_AUTH_TOKEN": "t"},
                                tmp_path, server_env)
    assert env == {"PATH": "p", "XDG_RUNTIME_DIR": str(tmp_path / "sock"),
                   "GHIDRA_MCP_STATELESS": "1", "GHIDRA_MCP_JSON_RESPONSE": " on "}


@pytest.mark.parametrize("name", ["GHIDRA_MCP_AUTH_TOKEN", "GHIDRA_MCP_ALLOWED_HOSTS", "GHIDRA_MCP_ALLOWED_ORIGINS",
                                  "GHIDRA_MCP_BIND_ADDRESS", "GHIDRA_MCP_FILE_ROOT", "GHIDRA_MCP_ALLOW_SCRIPTS",
                                  "ghidra_mcp_stateless", "PATH", "JAVA_TOOL_OPTIONS"])
def test_server_env_refuses_anything_outside_the_allow_list(name, tmp_path):
    with pytest.raises(rh.ServerEnvError, match="not allowed"):
        rh.parse_server_env([f"{name}=1"])
    with pytest.raises(rh.ServerEnvError):
        rh.server_environment({}, tmp_path, {name: "1"})


@pytest.mark.parametrize("item", ["GHIDRA_MCP_STATELESS", "=1", ""])
def test_server_env_refuses_a_malformed_pair(item):
    with pytest.raises(rh.ServerEnvError, match="NAME=VALUE"):
        rh.parse_server_env([item])


def test_server_env_keeps_values_verbatim_and_refuses_a_repeat():
    assert rh.parse_server_env(["GHIDRA_MCP_LAZY=", "GHIDRA_MCP_DEFAULT_GROUPS=a=b"]) == {
        "GHIDRA_MCP_LAZY": "", "GHIDRA_MCP_DEFAULT_GROUPS": "a=b"}
    with pytest.raises(rh.ServerEnvError, match="twice"):
        rh.parse_server_env(["GHIDRA_MCP_LAZY=1", "GHIDRA_MCP_LAZY=0"])


def test_start_refuses_a_disallowed_server_env_before_launching(tmp_path, monkeypatch, capsys):
    launched = []
    monkeypatch.setattr(rh.subprocess, "Popen", lambda *a, **k: launched.append(a))
    rc = rh.main(["start", "--ghidra-path", str(tmp_path), "--scratch", str(tmp_path / "s"),
                  "--server-env", "GHIDRA_MCP_AUTH_TOKEN=x"])
    assert rc == 2
    assert launched == []
    assert not (tmp_path / "s").exists()
    assert "GHIDRA_MCP_AUTH_TOKEN" in capsys.readouterr().err


def test_java_binary_uses_java_home(tmp_path):
    exe = "java.exe" if os.name == "nt" else "java"
    assert rh.java_binary(str(tmp_path)) == str(tmp_path / "bin" / exe)
    assert rh.java_binary(None) == "java"


def test_argfile_escapes_backslashes_and_quotes():
    assert rh.argfile_text(r'C:\a b\x.jar;C:\"q".jar') == '-cp "C:\\\\a b\\\\x.jar;C:\\\\\\"q\\".jar"\n'


def test_main_requires_a_ghidra_path_for_start(monkeypatch, tmp_path):
    monkeypatch.delenv("GHIDRA_INSTALL_DIR", raising=False)
    with pytest.raises(SystemExit):
        rh.main(["start", "--scratch", str(tmp_path)])


def test_stop_with_nothing_recorded_touches_nothing(tmp_path):
    assert rh.main(["stop", "--scratch", str(tmp_path)]) == 0


def test_stop_refuses_a_pid_whose_creation_time_does_not_match(tmp_path, monkeypatch):
    """A reused pid is someone else's process: here, this test's own."""
    calls = []
    monkeypatch.setattr(rh, "_terminate", calls.append)
    monkeypatch.setattr(rh, "_http", lambda *a, **k: calls.append(a))
    (tmp_path / rh.STATE_FILE).write_text(json.dumps({
        "pid": os.getpid(), "created": -1.0, "url": "http://127.0.0.1:1", "port": 1}))
    assert rh.main(["stop", "--scratch", str(tmp_path)]) == 0
    assert calls == []
    assert not (tmp_path / rh.STATE_FILE).exists()


def _recorded_server(scratch: Path, monkeypatch, exits_after_exit_ghidra: bool):
    """A recorded server whose process exits on /exit_ghidra, or never does."""
    _touch(scratch / rh.SNAPSHOT_DIR / "0" / "GhidraMCP-7.2.0.jar")
    (scratch / rh.STATE_FILE).write_text(json.dumps({
        "pid": 4242, "created": 9.0, "url": "http://127.0.0.1:1", "port": 1}))
    alive = {"v": True}

    def http(method, url, body=None, timeout=10.0):
        if url.endswith("/exit_ghidra") and exits_after_exit_ghidra:
            alive["v"] = False
        return {"pid": 4242}
    monkeypatch.setattr(rh, "_http", http)
    monkeypatch.setattr(rh, "process_created", lambda pid: 9.0 if alive["v"] else None)
    monkeypatch.setattr(rh, "_terminate", lambda pid: None)
    monkeypatch.setattr(rh, "port_in_use", lambda port: False)
    monkeypatch.setattr(rh.time, "sleep", lambda s: None)
    monkeypatch.setattr(rh, "STOP_TIMEOUT_SECONDS", 0)


def test_stop_removes_the_snapshot_once_the_server_has_exited(tmp_path, monkeypatch):
    _recorded_server(tmp_path, monkeypatch, exits_after_exit_ghidra=True)
    assert rh.main(["stop", "--scratch", str(tmp_path)]) == 0
    assert not (tmp_path / rh.SNAPSHOT_DIR).exists()
    assert not (tmp_path / rh.STATE_FILE).exists()


def test_stop_keeps_the_snapshot_while_the_server_still_runs_from_it(tmp_path, monkeypatch):
    _recorded_server(tmp_path, monkeypatch, exits_after_exit_ghidra=False)
    assert rh.main(["stop", "--scratch", str(tmp_path)]) == 1
    assert (tmp_path / rh.SNAPSHOT_DIR / "0" / "GhidraMCP-7.2.0.jar").is_file()
    assert (tmp_path / rh.STATE_FILE).exists()


def test_stop_removes_the_snapshot_of_a_server_that_is_already_gone(tmp_path, monkeypatch):
    _recorded_server(tmp_path, monkeypatch, exits_after_exit_ghidra=True)
    monkeypatch.setattr(rh, "process_created", lambda pid: None)
    assert rh.main(["stop", "--scratch", str(tmp_path)]) == 0
    assert not (tmp_path / rh.SNAPSHOT_DIR).exists()


def test_process_created_is_stable_for_a_live_process_and_none_for_a_dead_one():
    import subprocess
    import sys
    me = rh.process_created(os.getpid())
    assert me is not None and me == rh.process_created(os.getpid())
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    assert rh.process_created(child.pid) is None


def test_a_child_that_exited_but_was_not_waited_for_is_not_running():
    """Under pytest the server is this process's child, and Linux lists an exited child as a
    zombie until its parent waits for it. Counted as running, every stop took 62 s and failed."""
    import subprocess
    import sys
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    try:
        deadline = time.monotonic() + 10
        while rh.process_created(child.pid) is not None and time.monotonic() < deadline:
            time.sleep(0.05)
        assert rh.process_created(child.pid) is None
    finally:
        child.wait()


# ---------------------------------------------------------------- java version


@pytest.mark.parametrize("output,major", [
    ('openjdk version "25.0.5" 2025-10-21 LTS\nOpenJDK Runtime Environment Temurin-25.0.5+8', 25),
    ('openjdk version "21.0.9" 2025-10-21 LTS', 21),
    ('java version "1.8.0_402"', 8),
    ('openjdk version "26-ea" 2026-03-17', 26),
    ("no version here", None),
])
def test_java_major(output, major):
    assert rh.java_major(output) == major


class _Ran:
    def __init__(self, stderr="", stdout=""):
        self.stderr, self.stdout = stderr, stdout


def test_checked_java_requires_java_home():
    def never(*a, **k):
        raise AssertionError("must not run java without JAVA_HOME")
    with pytest.raises(rh.JavaError, match="JAVA_HOME is not set"):
        rh.checked_java(None, run=never)
    with pytest.raises(rh.JavaError, match="JAVA_HOME is not set"):
        rh.checked_java("", run=never)


def test_checked_java_refuses_an_older_jdk(tmp_path):
    seen = []

    def run(cmd, **kwargs):
        seen.append(cmd)
        return _Ran(stderr='openjdk version "21.0.9" 2025-10-21 LTS')
    with pytest.raises(rh.JavaError, match="Java 21; Ghidra 12.2 needs 25"):
        rh.checked_java(str(tmp_path), run=run)
    assert seen == [[rh.java_binary(str(tmp_path)), "-version"]]


def test_checked_java_accepts_25_and_returns_the_binary(tmp_path):
    java = rh.checked_java(str(tmp_path), run=lambda *a, **k: _Ran(stderr='openjdk version "25.0.5"'))
    assert java == rh.java_binary(str(tmp_path))


def test_checked_java_reports_an_unrunnable_or_unreadable_java(tmp_path):
    def missing(*a, **k):
        raise FileNotFoundError("no such file")
    with pytest.raises(rh.JavaError, match="cannot run"):
        rh.checked_java(str(tmp_path), run=missing)
    with pytest.raises(rh.JavaError, match="cannot read a version"):
        rh.checked_java(str(tmp_path), run=lambda *a, **k: _Ran(stderr="garbage"))


# ---------------------------------------------------------------- failed starts


class _Proc:
    def __init__(self, pid=4242, returncode=None):
        self.pid, self.returncode = pid, returncode

    def poll(self):
        return self.returncode


def test_log_tail_returns_the_last_lines(tmp_path):
    log = tmp_path / "server.log"
    log.write_text("\n".join(f"line {i}" for i in range(100)))
    assert rh.log_tail(log, 3) == "line 97\nline 98\nline 99"
    assert "no log" in rh.log_tail(tmp_path / "missing.log")


def test_provision_reports_an_exit_before_ready(tmp_path):
    msg = rh.provision(_Proc(returncode=1), "http://x", tmp_path, [], http=lambda *a, **k: {})
    assert msg == "server exited with 1 before answering"


def test_provision_reports_a_ready_timeout(tmp_path):
    def down(*a, **k):
        raise OSError("refused")
    msg = rh.provision(_Proc(), "http://x", tmp_path, [], http=down, ready_timeout=0, sleep=lambda s: None)
    assert msg.startswith("server did not answer within")


def _server(create=None, imported=None, pid=4242):
    calls = []

    def http(method, url, body=None, timeout=0):
        calls.append(url.rsplit("/", 1)[-1])
        if url.endswith("/instance_info"):
            return {"pid": pid}
        if url.endswith("/create_project"):
            if isinstance(create, Exception):
                raise create
            return create if create is not None else {"success": True}
        return imported if imported is not None else {"success": True}
    return http, calls


def test_provision_reports_create_project_failure(tmp_path):
    http, calls = _server(create={"error": "denied"})
    assert rh.provision(_Proc(), "http://x", tmp_path, ["a.dll"], http=http) == \
        "create_project failed: {'error': 'denied'}"
    assert calls == ["instance_info", "create_project"]
    http, _ = _server(create=OSError("reset"))
    assert rh.provision(_Proc(), "http://x", tmp_path, [], http=http) == "create_project failed: reset"


def test_provision_reports_import_failure(tmp_path):
    http, calls = _server(imported={"error": "no loader"})
    msg = rh.provision(_Proc(), "http://x", tmp_path, ["a.dll", "b.dll"], http=http)
    assert msg.startswith("import_file a.dll failed:") and "no loader" in msg
    assert calls == ["instance_info", "create_project", "import_file"]


def test_provision_succeeds(tmp_path):
    http, calls = _server()
    assert rh.provision(_Proc(), "http://x", tmp_path, ["a.dll"], http=http) is None
    assert calls == ["instance_info", "create_project", "import_file"]


def test_a_failed_start_stops_the_process_it_launched_and_prints_the_log(tmp_path, monkeypatch, capsys):
    stopped = []
    monkeypatch.setattr(rh, "port_in_use", lambda port: False)
    monkeypatch.setattr(rh, "checked_java", lambda home: "java")
    monkeypatch.setattr(rh, "classpath", lambda repo, ghidra, scratch: "cp")
    monkeypatch.setattr(rh, "process_created", lambda pid: 1.0)
    monkeypatch.setattr(rh.subprocess, "Popen", lambda *a, **k: _Proc(pid=777))
    monkeypatch.setattr(rh, "provision", lambda *a, **k: "import_file x failed: boom")
    monkeypatch.setattr(rh, "stop_recorded", lambda scratch: stopped.append(scratch) or 0)
    (tmp_path / "server.log").write_text("early\nFATAL: the reason\n")
    rc = rh.main(["start", "--ghidra-path", str(tmp_path), "--scratch", str(tmp_path), "--port", "1"])
    assert rc == 1
    assert stopped == [tmp_path.resolve()]
    recorded = json.loads((tmp_path / rh.STATE_FILE).read_text())
    assert recorded["pid"] == 777  # what stop_recorded reads: the launched process, by pid
    err = capsys.readouterr().err
    assert "start failed: import_file x failed: boom" in err
    assert "FATAL: the reason" in err


def test_start_refuses_without_a_usable_java_before_launching(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rh, "port_in_use", lambda port: False)
    monkeypatch.delenv("JAVA_HOME", raising=False)

    def no_launch(*a, **k):
        raise AssertionError("launched without a usable java")
    monkeypatch.setattr(rh.subprocess, "Popen", no_launch)
    rc = rh.main(["start", "--ghidra-path", str(tmp_path), "--scratch", str(tmp_path), "--port", "1"])
    assert rc == 1
    assert "JAVA_HOME is not set" in capsys.readouterr().err
