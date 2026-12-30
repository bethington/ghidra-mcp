"""Guard the check that a Docker image can decompile, and the CI job that runs it.

The ARM64 image once passed its health check and answered every decompile with
HTTP 200 while it could not decompile at all (#760). ``tools/docker_smoke_test.py``
exists to fail in exactly that case, so these tests feed it the responses the
broken and the fixed image gave, recorded on ARM64 on 2026-12-29. The rest pins
the CI job to two native architectures, since the ARM64 half is the one that can
break alone.
"""

from __future__ import annotations

import pathlib
import urllib.error

import pytest
import yaml

from tools import docker_smoke_test as smoke

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

# /force_decompile from the image without ARM64 natives. The status was 200.
BROKEN = {"error": "Decompiler failed to initialise for gnutrue: Could not find decompiler executable"}
# The same call against the image with them (`entry`, trimmed to the fields read).
ENTRY_C = (
    "\nvoid entry(undefined8 param_1)\n\n{\n  undefined8 in_stack_00000000;\n"
    "  undefined1 uStack0000000000000008;\n  \n"
    "  __libc_start_main(&LAB_001019e0,in_stack_00000000,&uStack0000000000000008,0,0,param_1);\n"
    "                    /* WARNING: Subroutine does not return */\n  abort();\n}\n\n"
)
WORKING = {"program": "gnutrue", "status": "success", "name": "entry", "decompiled": ENTRY_C}

ARM_PATHS = [
    "/opt/ghidra/Ghidra/Features/Decompiler/build/os/linux_arm_64/decompile",
    "/opt/ghidra/Ghidra/Features/Decompiler/build/os/linux_arm_64/sleigh",
    "/opt/ghidra/GPL/DemanglerGnu/build/os/linux_arm_64/demangler_gnu_v2_24",
    "/opt/ghidra/GPL/DemanglerGnu/build/os/linux_arm_64/demangler_gnu_v2_41",
    "/opt/ghidra/Ghidra/Features/FileFormats/build/os/linux_arm_64/lzfse",
]


def test_real_c_is_accepted():
    assert smoke.c_problem("entry", WORKING) is None


@pytest.mark.parametrize(
    "payload",
    [
        BROKEN,
        {"status": "success"},
        {"status": "success", "decompiled": ""},
        {"status": "success", "decompiled": "/* decompilation failed */"},
        {"status": "success", "decompiled": "void entry(void)\n\n{\n}\n"},
        {"status": "success", "decompiled": "void other(void)\n\n{\n  return;\n}\n"},
        "not json",
    ],
    ids=["no-decompiler", "no-field", "empty", "comment-only", "empty-body", "other-function", "text"],
)
def test_anything_else_is_a_problem(payload):
    assert smoke.c_problem("entry", payload)


def test_complete_natives_are_accepted():
    assert smoke.native_problems("aarch64", ARM_PATHS, "\tlibc.so.6 => /usr/lib/libc.so.6 (0x0)\n") == []


@pytest.mark.parametrize("name", smoke.NATIVE_BINARIES)
def test_each_missing_native_is_named(name):
    paths = [path for path in ARM_PATHS if not path.endswith(f"/{name}")]
    assert smoke.native_problems("aarch64", paths, "") == [f"os/linux_arm_64/{name} is missing or not executable"]


def test_natives_for_the_other_architecture_do_not_count():
    # The broken image did have every binary, for x86_64.
    x86_paths = [path.replace("/build/os/linux_arm_64/", "/os/linux_x86_64/") for path in ARM_PATHS]
    assert len(smoke.native_problems("aarch64", x86_paths, "")) == len(smoke.NATIVE_BINARIES)
    assert smoke.native_problems("x86_64", x86_paths, "") == []


def test_a_missing_library_is_reported():
    problems = smoke.native_problems("aarch64", ARM_PATHS, "\tlibstdc++.so.6 => not found\n")
    assert problems == ["missing shared library: libstdc++.so.6 => not found"]


def test_an_unknown_architecture_is_an_error():
    assert "riscv64" in smoke.native_problems("riscv64", ARM_PATHS, "")[0]


@pytest.fixture
def server(monkeypatch):
    """Replace HTTP with canned responses; a test overrides the ones it is about."""
    responses = {
        "/create_project": {"success": True},
        "/import_file": {"success": True, "path": "/gnutrue", "language": "AARCH64:LE:64:v8A"},
        "/analysis_status": {"name": "gnutrue", "analyzing": False, "analyzed": True},
        "/find_functions": {"functions": [{"name": "entry", "address": "00101f00"}]},
        "/force_decompile": WORKING,
    }

    def request(base_url, path, **kwargs):
        response = responses[path]
        if isinstance(response, Exception):
            raise response
        return response

    monkeypatch.setattr(smoke.mcp_http, "request", request)
    monkeypatch.setattr(smoke, "check_natives", lambda container: None)
    return responses


def test_a_working_stack_passes(server):
    assert smoke.main([]) == 0


@pytest.mark.parametrize(
    ("path", "response"),
    [
        ("/force_decompile", BROKEN),
        ("/force_decompile", {**WORKING, "decompiled": "void entry(void)\n{\n  return;\n}\n"}),
        ("/find_functions", {"functions": []}),
        ("/import_file", {"error": "no loader"}),
        ("/create_project", urllib.error.URLError("connection refused")),
    ],
    ids=["no-decompiler", "entry-calls-nothing", "no-functions", "import-fails", "server-down"],
)
def test_a_stack_that_does_not_work_fails(server, path, response, capsys):
    server[path] = response
    assert smoke.main([]) == 1
    assert "FAIL: " in capsys.readouterr().err


def test_missing_natives_fail_even_when_decompiling_works(server, monkeypatch):
    def missing(container):
        raise smoke.SmokeFailure("native binaries: os/linux_arm_64/lzfse is missing")

    monkeypatch.setattr(smoke, "check_natives", missing)
    assert smoke.main([]) == 1


def _docker_job() -> dict:
    workflow = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8"))
    return workflow["jobs"]["docker-image"]


def test_ci_checks_every_supported_architecture_natively():
    job = _docker_job()
    runners = {entry["arch"]: entry["runner"] for entry in job["strategy"]["matrix"]["include"]}
    assert set(runners) == set(smoke.PLATFORM_DIRS)
    assert runners["aarch64"].endswith("-arm"), "ARM64 must run on an ARM64 runner"
    assert not runners["x86_64"].endswith("-arm")
    assert job["strategy"]["fail-fast"] is False
    script = "\n".join(step.get("run", "") for step in job["steps"])
    assert 'test "$(uname -m)" = "${{ matrix.arch }}"' in script


def test_ci_starts_the_shipped_stack_and_runs_the_check():
    job = _docker_job()
    commands = [step.get("run", "") for step in job["steps"]]
    start = next(i for i, run in enumerate(commands) if "docker compose up" in run)
    check = next(i for i, run in enumerate(commands) if "tools.docker_smoke_test" in run)
    assert start < check
    assert "--build" in commands[start] and "--wait" in commands[start]
    assert job["steps"][start]["working-directory"] == "docker"
    assert not any("continue-on-error" in step for step in [job, *job["steps"]])
