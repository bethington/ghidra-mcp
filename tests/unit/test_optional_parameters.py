"""A parameter described as optional must be optional in the schema clients validate against.

Clients refuse a call that lacks a required parameter before it is sent, so the handler that
would have accepted it never runs.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

SCHEMA = Path(__file__).resolve().parents[1] / "conformance" / "snapshots" / "mcp_schema.snap"
SAYS_OPTIONAL = re.compile(r"^Optional\b|\bomit (it|for|to)\b", re.I)


def test_no_required_parameter_is_described_as_optional():
    tools = json.loads(SCHEMA.read_text(encoding="utf-8"))["tools"]
    wrong = [f"{tool['path']} {param['name']}" for tool in tools for param in tool["params"]
             if param["required"] and SAYS_OPTIONAL.search(param.get("description") or "")]
    assert wrong == [], "give these a defaultValue in @Param, or correct the description"
