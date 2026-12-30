"""Offline guards for the live tier: its tool ledger, its state diff, and its CI job."""
from __future__ import annotations

import pytest
import yaml

from tests.live import coverage
from tests.live.case import ANY, assert_changes
from tests.live.harness import REPO_ROOT
from tests.live.state import ABSENT, diff

WORKFLOW = REPO_ROOT / ".github" / "workflows" / "tests.yml"
JOB = "live-headless"


def test_every_headless_tool_has_a_live_case_or_a_reason():
    unproved = coverage.headless_tools() - coverage.proved()
    assert unproved - coverage.UNPROVED.keys() == set(), (
        "add a Read or Write case in tests/live/ for these tools")
    assert coverage.UNPROVED.keys() - unproved == set(), (
        "these now have a live case, or are gone: remove them from UNPROVED")


def test_live_cases_name_only_tools_the_headless_server_has():
    assert coverage.proved() - coverage.headless_tools() == set()


def test_diff_reports_added_removed_and_changed_keys():
    assert diff({"a": 1, "b": 1, "c": 1}, {"a": 1, "b": 2, "d": 1}) == {
        "b": (1, 2), "c": (1, ABSENT), "d": (ABSENT, 1)}


@pytest.mark.parametrize("actual, expected, words", [
    ({"fn/1/name": ("a", "b"), "fn/2/name": ("c", "d")}, {"fn/1/name": ("a", "b")}, "fn/2/name"),
    ({"fn/1/name": ("a", "x")}, {"fn/1/name": ("a", "b")}, "'a' -> 'x'"),
    ({}, {"fn/1/name": ("a", "b")}, "did not change"),
    ({}, {"fn/1/*": ANY}, "did not change"),
])
def test_an_extra_wrong_or_missing_change_fails(actual, expected, words):
    with pytest.raises(AssertionError, match=words.replace(">", ".")):
        assert_changes(actual, expected)


def test_a_change_the_case_lists_passes():
    assert_changes({"fn/1/name": ("a", "b"), "fn/1/tags": ([], ["t"])},
                   {"fn/1/name": ("a", "b"), "fn/1/*": ANY})


def test_ci_runs_the_live_tier_and_cannot_skip_it():
    jobs = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
    job = jobs[JOB]
    assert "if" not in job and "continue-on-error" not in job
    runs = [s for s in job["steps"] if "pytest tests/live/" in s.get("run", "")]
    assert len(runs) == 1
    assert "if" not in runs[0] and "continue-on-error" not in runs[0]
    assert runs[0]["env"]["GHIDRA_MCP_LIVE_REQUIRED"] == "1"


def test_build_status_fails_when_the_live_tier_fails():
    status = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]["build-status"]
    assert JOB in status["needs"]
    assert f"needs.{JOB}.result" in "\n".join(s.get("run", "") for s in status["steps"])
