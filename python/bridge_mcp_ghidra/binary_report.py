#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build an analysis report and LLM context from Ghidra JSON exports.

Pure standard library: nothing here calls Ghidra. The caller passes the JSON
arrays that the bridge already exposes (functions, strings, imports) and gets
back filtered, ranked data plus a ready-to-use prompt.

Filtering is heuristic, modelled on IDA auto-analysis pipelines:

- runtime functions (libc/WinAPI names, compiler-generated prefixes) are
  separated from user functions
- strings that are too short, too long, all digits/punctuation, or compiler
  bookkeeping text are dropped
- user functions are ranked by reference count
"""
import re
from typing import Any, Dict, List, Optional

#: Name patterns that usually identify compiler/runtime generated functions.
SYSTEM_FUNCTION_PATTERNS = (
    re.compile(r"^_"),            # _start, _fini, __libc_start_main, _Z (C++ mangled)
    re.compile(r"@"),             # MSVC decorated names
    re.compile(r"\?"),            # MSVC mangled names
    re.compile(r"^\.?_?imp_"),    # import thunks
    re.compile(r"^_?GI_"),        # Ghidra-generated glue
    re.compile(r"^_?thunk_"),
    re.compile(r"^_?register_"),
    re.compile(r"^_?do_global"),
    re.compile(r"^_?libc_"),
    re.compile(r"^_?stack_"),
    re.compile(r"^_?frame_"),
    re.compile(r"^_?init_"),
    re.compile(r"^_?fini_"),
    re.compile(r"^_?cxa_"),
    re.compile(r"^_?assert"),
)

#: Known C runtime and WinSock function names.
SYSTEM_FUNCTION_NAMES = frozenset({
    "printf", "sprintf", "fprintf", "vprintf",
    "scanf", "sscanf", "fscanf",
    "malloc", "calloc", "realloc", "free",
    "memcpy", "memset", "memmove", "memcmp",
    "strcpy", "strlen", "strcmp", "strcat",
    "fopen", "fclose", "fread", "fwrite",
    "open", "close", "read", "write",
    "socket", "bind", "listen", "accept", "connect",
    "send", "recv",
    "exit", "abort",
})

_PUNCTUATION_ONLY_RE = re.compile(r"^[\d\s.,;:!?\-_]+$")
_MAX_STRING_LENGTH = 200


def is_system_function(name: str) -> bool:
    """True when ``name`` looks like a runtime or compiler-generated function."""
    if not name:
        return False
    if name in SYSTEM_FUNCTION_NAMES:
        return True
    return any(pattern.search(name) for pattern in SYSTEM_FUNCTION_PATTERNS)


def is_effective_string(text: str) -> bool:
    """True when ``text`` looks like a meaningful string rather than noise."""
    if not text or len(text) < 2 or len(text) > _MAX_STRING_LENGTH:
        return False
    if _PUNCTUATION_ONLY_RE.match(text):
        return False
    if text.startswith("GCC:") or text.startswith("GNU"):
        return False
    if text.startswith("_") and text.endswith("_"):
        return False
    return True


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _string_value(item: Any) -> str:
    if isinstance(item, str):
        return item
    if isinstance(item, dict):
        value = item.get("value", item.get("string", ""))
        return value if isinstance(value, str) else str(value)
    return str(item)


def _build_llm_prompt(result: Dict[str, Any]) -> str:
    """Render the report as an analysis prompt for an LLM."""
    lines = ["You are analysing a binary. Structured information extracted from it follows.", ""]
    lines.append("## Overview")
    lines.append(f"- Total functions: {result['total_functions']}")
    lines.append(f"- User-defined functions: {result['user_functions']}")
    lines.append(f"- Imported API functions: {len(result['imports'])}")
    lines.append("")

    if result.get("imports"):
        lines.append("## Imported APIs")
        for entry in result["imports"][:30]:
            if isinstance(entry, dict):
                library = entry.get("library", entry.get("lib", "unknown"))
                lines.append(f"- {entry.get('name', '')} (from {library})")
            else:
                lines.append(f"- {entry}")
        lines.append("")

    if result.get("effective_strings"):
        lines.append("## Effective strings")
        for value in result["effective_strings"][:50]:
            lines.append(f'  "{value}"')
        lines.append("")

    if result.get("top_functions"):
        lines.append("## Key functions (ranked by reference count)")
        for function in result["top_functions"][:20]:
            lines.append(f"  {function['name']}: referenced {function['ref_count']} times")
        lines.append("")

    lines.append("Using the information above:")
    lines.append("1. Describe the likely purpose and main functionality of the binary.")
    lines.append("2. Identify possible security risks or suspicious behaviour.")
    lines.append("3. Suggest next steps for reverse engineering.")
    return "\n".join(lines)


def build_report(functions: Any, strings: Optional[Any] = None,
                 imports: Optional[Any] = None) -> Dict[str, Any]:
    """Filter and rank Ghidra exports and build the LLM prompt.

    Args:
        functions: list of function dicts with ``name``, optional ``address``
            and ``reference_count``
        strings: list of string values or ``{"value": ...}`` dicts
        imports: list of import entries

    Returns:
        Report dict with counts, effective strings, top functions and
        ``llm_prompt``.
    """
    function_list = functions if isinstance(functions, list) else []
    string_list = strings if isinstance(strings, list) else []
    import_list = imports if isinstance(imports, list) else []

    result: Dict[str, Any] = {
        "total_functions": len(function_list),
        "user_functions": 0,
        "system_functions": 0,
        "effective_strings": [],
        "effective_strings_count": 0,
        "imports": import_list[:200],
        "top_functions": [],
    }

    user_functions: List[Dict[str, Any]] = []
    for entry in function_list:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", ""))
        if is_system_function(name):
            result["system_functions"] += 1
            continue
        result["user_functions"] += 1
        user_functions.append({
            "name": name,
            "address": str(entry.get("address", "")),
            "ref_count": _as_int(entry.get("reference_count", entry.get("ref_count", 0))),
        })

    user_functions.sort(key=lambda item: -item["ref_count"])
    result["top_functions"] = user_functions[:20]

    seen = set()
    for item in string_list:
        text = _string_value(item)
        if text in seen or not is_effective_string(text):
            continue
        seen.add(text)
        result["effective_strings"].append(text)
    result["effective_strings_count"] = len(result["effective_strings"])

    result["llm_prompt"] = _build_llm_prompt(result)
    return result
