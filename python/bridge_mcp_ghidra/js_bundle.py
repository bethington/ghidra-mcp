"""Structure extraction from a JavaScript bundle.

Reads an esbuild / Bun / webpack-style bundle as text (nothing is executed)
and reports what an analyst usually looks for first: module wrapper names,
embedded URLs, ``process.env`` lookups, version and feature-flag literals,
module specifiers, the most-frequent method calls, and the longer string
literals. Stdlib only; every section is sorted and capped so the output stays
small and reproducible.
"""

from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

MAX_MODULES = 30
MAX_URLS = 20
MAX_VERSIONS = 20
MAX_FLAGS = 30
MAX_SPECIFIERS = 30
MAX_BUN_PATHS = 20
MAX_HOTSPOTS = 20
MAX_STRINGS = 40
MIN_HOTSPOT_CALLS = 3
MIN_STRING_LENGTH = 8
MAX_STRING_LENGTH = 120


class JsBundleError(ValueError):
    """The bundle cannot be read or is empty."""


# esbuild wraps each module in an arrow IIFE (``var x = (() => {...})()``) or a
# lazy initializer (``var x = __esm(() => {...})``); rollup/webpack output uses
# ordinary named functions. Anchored at line starts to avoid matching call sites.
_ESBUILD_IIFE_RE = re.compile(r"(?m)^\s*var\s+([A-Za-z_$][\w$]*)\s*=\s*\(\(\)\s*=>\s*\{")
_ESBUILD_LAZY_RE = re.compile(r"(?m)^\s*var\s+([A-Za-z_$][\w$]*)\s*=\s*\w+\(\(\)\s*=>\s*\{")
_NAMED_FUNCTION_RE = re.compile(r"(?m)^\s*function\s+([A-Za-z_$][\w$]{2,})\s*\([^)]*\)\s*\{")

_URL_RE = re.compile(r"""https?://[^\s"'`),;\\]{5,200}""")
_FILE_URL_RE = re.compile(r"""file://[^\s"'`),;\\]{5,200}""")
_ENV_DOT_RE = re.compile(r"process\.env\.([A-Za-z_][\w]*)")
_ENV_BRACKET_RE = re.compile(r"""process\.env\[["']([^"']+)["']\]""")
_VERSION_RE = re.compile(r"""["'`](\d+\.\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z]+(?:\.[0-9A-Za-z]+)*)?)["'`]""")
_FLAG_RE = re.compile(r"""["'`]([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)["'`]""")
_METHOD_CALL_RE = re.compile(r"\.([A-Za-z_$][\w$]*)\s*\(")
_REQUIRE_RE = re.compile(r"""\brequire\s*\(\s*["']([^"']+)["']\s*\)""")
_FROM_RE = re.compile(r"""\bfrom\s*["']([^"']+)["']""")
_DYNAMIC_IMPORT_RE = re.compile(r"""\bimport\s*\(\s*["']([^"']+)["']\s*\)""")
_BUN_PATH_RE = re.compile(r"""(?:B:/~BUN/|/?~BUN/|\$bunfs/)[^\s"'`)]+""")

_MODULE_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".json", ".node", ".wasm")


def _unique_sorted(values, cap: int) -> list[str]:
    return sorted(set(values))[:cap]


def _string_literals(source: str) -> list[str]:
    """Contents of '...', "..." and `...` literals, in source order.

    A small scanner rather than a regex, so a quote inside a string
    (``"say \\"hi\\""``) does not pair with the next opening quote. Line and
    block comments are skipped; regex literals are not recognised.
    """
    literals: list[str] = []
    index = 0
    length = len(source)
    while index < length:
        char = source[index]
        if char == "/" and index + 1 < length:
            following = source[index + 1]
            if following == "/":
                newline = source.find("\n", index)
                index = length if newline < 0 else newline + 1
                continue
            if following == "*":
                end = source.find("*/", index + 2)
                index = length if end < 0 else end + 2
                continue
        if char not in "\"'`":
            index += 1
            continue
        start = index + 1
        index = start
        while index < length:
            current = source[index]
            if current == "\\":
                index += 2
                continue
            if current == char:
                literals.append(source[start:index])
                index += 1
                break
            if current == "\n" and char != "`":
                break
            index += 1
        else:
            break
    return literals


def _count_stats(source: str) -> dict:
    lines = source.splitlines()
    return {
        "chars": len(source),
        "lines": len(lines),
        "avg_line_length": round(len(source) / max(len(lines), 1), 1),
        "string_literals": sum(1 for literal in _string_literals(source) if len(literal) >= 4),
        "function_defs": len(re.findall(r"\bfunction\s+[\w$]*\s*\(", source)),
        "arrow_functions": len(re.findall(r"\)\s*=>", source)),
        "require_calls": len(re.findall(r"\brequire\s*\(", source)),
        "import_statements": len(re.findall(r"\bimport\s", source)),
        "export_statements": len(re.findall(r"\bexport\s", source)),
    }


def _module_wrappers(source: str) -> list[dict]:
    """Named module wrappers, in order of first appearance (name+kind deduped)."""
    found: list[tuple[int, str, str]] = []
    for pattern, kind in (
        (_ESBUILD_IIFE_RE, "esbuild_iife"),
        (_ESBUILD_LAZY_RE, "esbuild_lazy"),
        (_NAMED_FUNCTION_RE, "function"),
    ):
        for match in pattern.finditer(source):
            found.append((match.start(1), kind, match.group(1)))
    found.sort()
    seen: set[tuple[str, str]] = set()
    modules: list[dict] = []
    for offset, kind, name in found:
        key = (kind, name)
        if key in seen:
            continue
        seen.add(key)
        modules.append({"name": name, "kind": kind})
        if len(modules) >= MAX_MODULES:
            break
    return modules


def _urls(source: str) -> list[str]:
    urls = [m.group(0) for m in _URL_RE.finditer(source)]
    urls += [m.group(0) for m in _FILE_URL_RE.finditer(source)]
    return _unique_sorted(urls, MAX_URLS)


def _env_vars(source: str) -> list[str]:
    names = [m.group(1) for m in _ENV_DOT_RE.finditer(source)]
    names += [m.group(1) for m in _ENV_BRACKET_RE.finditer(source)]
    return _unique_sorted(names, MAX_FLAGS)


def _versions(source: str) -> list[str]:
    return _unique_sorted((m.group(1) for m in _VERSION_RE.finditer(source)), MAX_VERSIONS)


def _feature_flags(source: str, env_vars: list[str]) -> list[str]:
    """Quoted UPPER_CASE literals, skipping names already read from process.env."""
    env = set(env_vars)
    flags = [
        m.group(1)
        for m in _FLAG_RE.finditer(source)
        if 5 <= len(m.group(1)) <= 48 and m.group(1) not in env
    ]
    return _unique_sorted(flags, MAX_FLAGS)


def _module_specifiers(source: str) -> list[str]:
    specs: list[str] = []
    for pattern in (_REQUIRE_RE, _FROM_RE, _DYNAMIC_IMPORT_RE):
        specs.extend(m.group(1) for m in pattern.finditer(source))
    return _unique_sorted(
        (
            spec
            for spec in specs
            if spec.startswith(("./", "../")) or spec.lower().endswith(_MODULE_EXTENSIONS)
        ),
        MAX_SPECIFIERS,
    )


def _bun_paths(source: str) -> list[str]:
    return _unique_sorted((m.group(0) for m in _BUN_PATH_RE.finditer(source)), MAX_BUN_PATHS)


def _call_hotspots(source: str) -> list[dict]:
    counts = Counter(m.group(1) for m in _METHOD_CALL_RE.finditer(source))
    ranked = sorted(
        ((name, count) for name, count in counts.items() if count >= MIN_HOTSPOT_CALLS),
        key=lambda item: (-item[1], item[0]),
    )
    return [{"method": name, "calls": count} for name, count in ranked[:MAX_HOTSPOTS]]


def _meaningful_strings(source: str) -> list[str]:
    """Longer string literals, skipping paths, URLs and key-like values."""
    seen: set[str] = set()
    for value in _string_literals(source):
        if not (MIN_STRING_LENGTH <= len(value) <= MAX_STRING_LENGTH):
            continue
        if "\n" in value or not value.isascii():
            continue
        if " " not in value and "/" in value:
            continue
        if value.startswith(("http://", "https://", "file://", "B:/", "$bunfs/", "/", "sk-")):
            continue
        if value.endswith(_MODULE_EXTENSIONS):
            continue
        seen.add(value)
    ranked = sorted(seen, key=lambda value: (-len(value), value))
    return ranked[:MAX_STRINGS]


def analyze_js_bundle_text(source: str) -> dict:
    """Analyze a JavaScript bundle held in memory."""
    env_vars = _env_vars(source)
    return {
        "stats": _count_stats(source),
        "modules": _module_wrappers(source),
        "urls": _urls(source),
        "env_vars": env_vars,
        "versions": _versions(source),
        "feature_flags": _feature_flags(source, env_vars),
        "module_specifiers": _module_specifiers(source),
        "bun_paths": _bun_paths(source),
        "call_hotspots": _call_hotspots(source),
        "strings": _meaningful_strings(source),
    }


def summarize_js_bundle(file_path: str | Path) -> dict:
    """Read a JavaScript file or bundle and return its structural summary."""
    path = Path(file_path)
    if not path.is_file():
        raise JsBundleError(f"file not found: {file_path}")
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise JsBundleError(f"cannot read {file_path}: {exc}") from exc
    if not source.strip():
        raise JsBundleError(f"{file_path}: file is empty")
    summary = analyze_js_bundle_text(source)
    summary["file"] = str(file_path)
    summary["file_bytes"] = path.stat().st_size
    return summary
