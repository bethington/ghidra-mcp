# Code conventions

Moved from `CLAUDE.md` (Code Conventions, Convention Enforcement).

## Code Conventions

**[CODING_STANDARDS.md](../../CODING_STANDARDS.md) is the rulebook** — loud failures and
no fallback defaults, derive-never-restate, one code path per question, guards
that hold against an agent, ratchets in both directions. Each rule names what
enforces it. A review treats a breach as a hard finding. In short:

- All endpoints return JSON
- Transactions must be committed for Ghidra database changes
- Prefer batch operations over individual calls
- `@Param` defaults to `ParamSource.QUERY`, but `AnnotationScanner.resolveParam` falls back to the other source when the declared one does not carry the parameter, so `program` (or any parameter) in a POST JSON body is found too. The declared source wins when both carry it. Before that fallback, a body `program` was silently ignored and writes landed in whichever program was current.

## Convention Enforcement (Opinionated Tooling)

The longer this project was used across many versions and hundreds of thousands of functions, the less reliable prompt-only discipline became. Models drift, improvise, and skip conventions in much the same way people do.

The tools actively enforce RE documentation standards. This is intentional. v5.0 moves conventions into the tool layer so documentation stays readable, reusable, and consistent across both solo large-scale RE workflows and teams.

- **`NamingConventions.java`**: Centralized validation. All naming tools route through this.
- **Struct fields**: Auto-prefixed with correct Hungarian notation on `create_struct`, `add_struct_field`, `modify_struct_field`. The model doesn't need to know the prefix rules -- the tool handles it.
- **Function names**: `rename_function` warns on non-PascalCase, missing verbs, short names. Module prefixes (`UPPERCASE_`) are accepted and validated separately.
- **Globals/Labels**: `rename_symbol` warns if globals lack `g_` prefix or labels aren't snake_case.
- **Plate comments**: `batch_set_comments` warns on missing Algorithm/Parameters/Returns sections.
- **Type changes**: `set_variable_type` rejects `undefined` -> `undefined` (no-op protection).
- **Completeness scoring**: `analyze_function_completeness` returns budgeted scores with log-scaled deductions. Structural deductions are fully forgiven in effective_score.

When building new tools or modifying existing ones, wire validation through `NamingConventions` to maintain consistency.
