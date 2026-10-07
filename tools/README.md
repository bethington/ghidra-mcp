# Tools Directory

Utility scripts and tooling for the Ghidra MCP Server project.

## What's here

```text
tools/
├── setup/                         # setup, build, deploy, version-bump CLI
│                                  #   python -m tools.setup --help
├── context_analysis/              # tool-schema context-window measurement
├── audit_endpoint_categories.py   # catalog `category` vs @McpTool annotations
├── audit_server_scope.py          # derives each endpoint's `servers` field
├── gen_readme_api_reference.py    # renders README's API Reference section
├── param_description_inventory.py # @Param annotations with no description
├── release_evidence.py            # live-regression evidence for release.yml
├── ghidra_server_health_check.py  # bounded health probe and doctor mode
├── upgrade_project_language.py    # SLEIGH language upgrade for a project
├── build_reference_index.py       # BSim reference index from labelled binaries
└── launch-ghidra-scoped.ps1       # start Ghidra scoped to one project folder
```

## Legacy function-documentation scripts

Three older scripts (`scan_undocumented_functions.py`,
`scan_functions_mcp.py`, `document_function.py`) were archived to
`docs/archive/legacy-tools/` in v5.10 and **removed in 7.0.0**: they called
endpoints the 7.0.0 tool consolidation removed, so they no longer ran. They
survive in git history (`git log --all -- docs/archive/legacy-tools`).
Their successor, fun-doc, now lives in the `d2-game-exe` repository.

## Setup CLI

The `setup/` package is the actively maintained tooling. Use it for
every build/deploy/release flow:

```bash
# show all subcommands
python -m tools.setup --help

# common ones
python -m tools.setup build
python -m tools.setup preflight      --ghidra-path F:\ghidra_12.1.2_PUBLIC
python -m tools.setup deploy         --ghidra-path F:\ghidra_12.1.2_PUBLIC
python -m tools.setup bump-version   --new 5.10.0
python -m tools.setup verify-version
```

See [`CLAUDE.md`](../CLAUDE.md) → **Build & Deploy** for the full
workflow including the Gradle alternative.

## Adding a tool

If you have a one-off script that genuinely doesn't fit inside
`tools/setup/` or `ghidra_scripts/`, drop a standalone file here with a
clear docstring and add a line to the tree above. Most of the time,
though, the right home for new utility code is one of those two
existing locations.

---

The scripts that talk to a running server (the health check, the language
upgrade's `--verify`) use its HTTP endpoint (default: `http://127.0.0.1:8089`).
The audit and render scripts read the repository only.
