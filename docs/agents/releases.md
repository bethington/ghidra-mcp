# Releases

Moved from `CLAUDE.md`.

## Releases

Use `docs/releases/RELEASE_CHECKLIST.md` as the canonical release runbook. Do
not duplicate the whole checklist here; keep this file light enough to fit in
agent context.

Release floor before tagging or publishing:

```text
python -m tools.setup verify-version                    # no backend, no Maven needed
./gradlew buildExtension -PGHIDRA_INSTALL_DIR=F:/ghidra_12.2_PUBLIC
pytest tests/unit/ -v --no-cov
python -m tools.setup deploy --ghidra-path F:\ghidra_12.2_PUBLIC --test release
git add docs/releases/live-regression-evidence.json   # the tier writes it; commit it
```

**That fourth command must run with `TOOLS_SETUP_BACKEND` unset or `maven`** —
see "Build & Deploy" in [build-deploy.md](build-deploy.md): the Gradle backend's `deploy` runs no tier and refuses
one. It does not need the `mvn` binary; it deploys whatever archive the second
step produced.

Run UI-touching deploy/regression only after confirming the current Ghidra UI
state when modal dialogs may be present.

**That last `--test release` is load-bearing in CI, not just locally.** A
passing run writes `docs/releases/live-regression-evidence.json`, and
`release.yml` / `pre-release.yml` refuse to publish without it. It records a
**source fingerprint**, not a timestamp: touch `src/main/java`, the bridge,
`tools/setup`, the benchmark fixture, the catalog, `pom.xml` or `build.gradle`
afterwards and the release fails until the tier is re-run; touch the CHANGELOG
and it does not. The tier cannot run in CI because no self-hosted runner is
registered, deliberately (a fork PR would run a stranger's code on this
machine). Why the gate is evidence rather than a CI job: the `release.yml` row
of [docs/TESTING_MATRIX.md](../TESTING_MATRIX.md).
