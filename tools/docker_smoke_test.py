#!/usr/bin/env python3
"""Prove that a running headless Docker stack can decompile, not only that it is up.

Why this exists
---------------
Ghidra's release zip has Linux native binaries for x86_64 only. On ARM64 the
headless image built, started and passed its health check, and then failed every
decompile with ``os/linux_arm_64/decompile does not exist`` (#760). Two things
hid it: no workflow built the image, and the failing calls answered HTTP 200
with the reason in an ``error`` field. So this check reads the C itself. A
healthy container or a 200 is not evidence.

It checks a stack that is already running; ``tests.yml`` starts it with
``docker/docker-compose.yml``, the file users run. To run it by hand::

    cd docker
    export GHIDRA_MCP_AUTH_TOKEN=$(openssl rand -hex 32)
    docker compose up -d --build --wait
    cd ..
    python -m tools.docker_smoke_test

It creates a project and imports a binary, so point it at a throwaway stack.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
import urllib.error

from tools import mcp_http

DEFAULT_URL = "http://127.0.0.1:8089"
DEFAULT_CONTAINER = "ghidra-mcp"
PROJECT = "docker_smoke_test"

# In every glibc image, for the image's own architecture.
SAMPLE_BINARY = "/usr/bin/true"
# The program entry point always hands over to this libc function, so C that
# names it was decompiled from the sample and is not an empty shell.
ENTRY_CALLS = "__libc_start_main"
FUNCTION_LIMIT = 10
ANALYSIS_TIMEOUT_S = 180

# The Linux executables Ghidra 12.2 needs. The release zip has them under
# os/linux_x86_64/; buildNatives puts them under build/os/linux_arm_64/.
NATIVE_BINARIES = ("decompile", "sleigh", "demangler_gnu_v2_24", "demangler_gnu_v2_41", "lzfse")
PLATFORM_DIRS = {"x86_64": "linux_x86_64", "aarch64": "linux_arm_64"}


class SmokeFailure(RuntimeError):
    """The stack is up but does not do its job."""


def c_problem(name: str, payload: object) -> str | None:
    """Return why a ``/force_decompile`` response is not real C, or None if it is."""
    try:
        mcp_http.ensure_ok("/force_decompile", payload)
    except RuntimeError as exc:
        return str(exc)
    code = payload.get("decompiled") if isinstance(payload, dict) else None
    if not isinstance(code, str) or not code.strip():
        return "the response has no C in `decompiled`"
    body = re.search(rf"\b{re.escape(name)}\s*\([^{{]*\)\s*\{{(.*)\}}", code, re.S)
    if body is None:
        return f"`decompiled` does not define {name}: {code[:200]!r}"
    if ";" not in body.group(1):
        return f"{name} has no statements: {code[:200]!r}"
    return None


def native_problems(machine: str, paths: list[str], ldd_output: str) -> list[str]:
    """Return what is wrong with the image's native binaries, given what is in it."""
    if machine not in PLATFORM_DIRS:
        return [f"unknown container architecture {machine!r}; add it to PLATFORM_DIRS"]
    platform_dir = PLATFORM_DIRS[machine]
    problems = [
        f"os/{platform_dir}/{name} is missing or not executable"
        for name in NATIVE_BINARIES
        if not any(path.endswith(f"/os/{platform_dir}/{name}") for path in paths)
    ]
    problems += [f"missing shared library: {line.strip()}" for line in ldd_output.splitlines() if "not found" in line]
    return problems


def _docker_exec(container: str, *command: str) -> str:
    result = subprocess.run(["docker", "exec", container, *command], capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise SmokeFailure(f"docker exec {container} {command[0]} failed: {(result.stderr or result.stdout).strip()}")
    return result.stdout


def check_natives(container: str) -> None:
    machine = _docker_exec(container, "uname", "-m").strip()
    platform_dir = PLATFORM_DIRS.get(machine, "")
    found = _docker_exec(
        container, "find", "/opt/ghidra", "-path", f"*/os/{platform_dir}/*", "-type", "f", "-executable"
    )
    paths = [path for path in found.splitlines() if path.rsplit("/", 1)[-1] in NATIVE_BINARIES]
    ldd_output = _docker_exec(container, "ldd", *paths) if paths else ""
    problems = native_problems(machine, paths, ldd_output)
    if problems:
        raise SmokeFailure("native binaries: " + "; ".join(problems))
    print(f"native binaries: {len(paths)} present for {machine}, no missing library")


def check_decompile(base_url: str, token: str | None) -> None:
    def call(path: str, **kwargs) -> dict:
        try:
            payload = mcp_http.request(base_url, path, auth_token=token, timeout=120, **kwargs)
        except urllib.error.HTTPError as exc:
            raise SmokeFailure(f"{path} returned HTTP {exc.code}: {exc.read(500).decode(errors='replace')}") from exc
        except OSError as exc:
            raise SmokeFailure(f"{path}: cannot reach {base_url}: {exc}") from exc
        if not isinstance(payload, dict):
            raise SmokeFailure(f"{path} did not return a JSON object: {str(payload)[:200]!r}")
        return payload

    def call_ok(path: str, **kwargs) -> dict:
        payload = call(path, **kwargs)
        try:
            mcp_http.ensure_ok(path, payload)
        except RuntimeError as exc:
            raise SmokeFailure(str(exc)) from exc
        return payload

    call_ok("/create_project", method="POST", data={"parentDir": "/projects", "name": PROJECT})
    imported = call_ok("/import_file", method="POST", data={"file_path": SAMPLE_BINARY})
    program = imported["path"]
    print(f"imported {SAMPLE_BINARY} as {program} ({imported['language']})")

    deadline = time.monotonic() + ANALYSIS_TIMEOUT_S
    while True:
        status = call_ok("/analysis_status", params={"program": program})
        if status["analyzed"] and not status["analyzing"]:
            break
        if time.monotonic() > deadline:
            raise SmokeFailure(f"analysis did not finish in {ANALYSIS_TIMEOUT_S} s: {status}")
        time.sleep(1)

    listing = {"is_thunk": "false", "is_external": "false", "limit": FUNCTION_LIMIT, "program": program}
    functions = call_ok("/find_functions", params=listing)["functions"]
    if not any(function["name"] == "entry" for function in functions):
        by_name = call_ok("/find_functions", params={"name_pattern": "entry", "program": program})["functions"]
        functions += [function for function in by_name if function["name"] == "entry"]

    failures = []
    entry_code = None
    for function in functions:
        name, address = function["name"], function["address"]
        payload = call("/force_decompile", params={"address": address, "program": program})
        problem = c_problem(name, payload)
        print(f"  {address} {name}: {problem or 'ok'}")
        if problem:
            failures.append(f"{address} {name}: {problem}")
        elif name == "entry":
            entry_code = payload["decompiled"]
    if failures:
        raise SmokeFailure(f"{len(failures)} of {len(functions)} functions did not decompile; first: {failures[0]}")
    if entry_code is None:
        raise SmokeFailure(f"{SAMPLE_BINARY} has no `entry` function to check")
    if ENTRY_CALLS not in entry_code:
        raise SmokeFailure(f"`entry` does not call {ENTRY_CALLS}: {entry_code[:300]!r}")
    print(f"decompiled {len(functions)} of {len(functions)} functions; entry is:\n{entry_code.strip()}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=DEFAULT_URL, help=f"headless server (default {DEFAULT_URL})")
    parser.add_argument("--container", default=DEFAULT_CONTAINER, help=f"its container (default {DEFAULT_CONTAINER})")
    args = parser.parse_args(argv)

    # Run both checks even when the first fails: together they say whether a
    # missing binary is the reason nothing decompiles.
    failures = []
    for check in (
        lambda: check_natives(args.container),
        lambda: check_decompile(args.url, mcp_http.bearer_token()),
    ):
        try:
            check()
        except SmokeFailure as exc:
            failures.append(str(exc))
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    if failures:
        return 1
    print("PASS: the image decompiles")
    return 0


if __name__ == "__main__":
    sys.exit(main())
