"""Guard how docker/Dockerfile fails when it cannot provide Ghidra's natives.

The steps are run, not matched as text, with stubs standing in for every command
that would touch the machine. ``set -e`` ignores a failure inside an ``&&``
chain, which reads like it stops and does not, so only running it shows that.
"""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess

import pytest

DOCKERFILE = pathlib.Path(__file__).resolve().parents[2] / "docker" / "Dockerfile"
SH = shutil.which("sh")

pytestmark = pytest.mark.skipif(SH is None, reason="needs a POSIX sh")


def _instructions() -> list[str]:
    text = DOCKERFILE.read_text(encoding="utf-8").replace("\r\n", "\n")
    lines = [line for line in text.split("\n") if not line.lstrip().startswith("#")]
    joined = re.sub(r"\\\n", " ", "\n".join(lines))
    return [line.strip() for line in joined.split("\n") if line.strip()]


def _step(marker: str) -> str:
    steps = [step[4:] for step in _instructions() if step.startswith("RUN ") and marker in step]
    assert len(steps) == 1, f"expected one RUN step containing {marker!r}, found {len(steps)}"
    return steps[0]


def _run(script: str, stub_dir: pathlib.Path, arch: str, failing: str = ""):
    """Run a step with stubs that log their name; the one named ``failing`` exits 100."""
    for name in ("apt-get", "find", "rm", "uname"):
        body = f'echo "{arch}"' if name == "uname" else f'echo "{name} $*" >> calls.log'
        code = f'case "{name} $*" in "{failing}"*) exit 100 ;; esac\n' if failing else ""
        stub = stub_dir / name
        stub.write_text(f"#!/bin/sh\n{body}\n{code}", encoding="utf-8", newline="\n")
        stub.chmod(0o755)
    result = subprocess.run(
        [SH, "-c", f'PATH="$PWD:$PATH"; export PATH; {script}'],
        cwd=stub_dir,
        capture_output=True,
        text=True,
        timeout=30,
    )
    log = stub_dir / "calls.log"
    return result, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_supported_architectures_pass_the_check(tmp_path, arch):
    result, _ = _run(_step("unsupported architecture"), tmp_path, arch)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("arch", ["ppc64le", "s390x", "riscv64"])
def test_an_unsupported_architecture_is_named(tmp_path, arch):
    result, _ = _run(_step("unsupported architecture"), tmp_path, arch)
    assert result.returncode == 1
    assert f"unsupported architecture '{arch}'" in result.stderr


def test_the_architecture_is_checked_before_anything_is_downloaded():
    runs = [step for step in _instructions() if step.startswith("RUN ")]
    assert "unsupported architecture" in runs[0]


@pytest.mark.parametrize("failing", ["apt-get update", "apt-get install"])
def test_a_failed_apt_get_stops_the_native_build(tmp_path, failing):
    result, calls = _run(_step("buildNatives"), tmp_path, "aarch64", failing)
    assert result.returncode == 100, "the step must stop with apt-get's own exit code"
    assert calls[-1].startswith(failing), f"ran on after the failure: {calls}"
    assert "gradle" not in result.stderr


def test_x86_64_skips_the_native_build(tmp_path):
    result, calls = _run(_step("buildNatives"), tmp_path, "x86_64")
    assert result.returncode == 0, result.stderr
    assert calls == []
