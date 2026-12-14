# AGENTS.md

Guidance for AI coding assistants working **on** or **with** tooljigi.

## Using tooljigi in an application

- Prefer `@jigi.protect` or a framework adapter; a direct tool call that skips both is not enforced.
- Open one `jigi.context(caller)` per request. Do not resolve roles from model output - only from the
  application's authenticated user.
- Do not add a gate that always returns `{"verdict": "allow"}` to "make it work": find which gate denies
  (`decision.gate`, `decision.reason`) and fix that rule.
- Keep top-level TOML keys (`version`) above the first `[table]`.

## Working on this repository

- No runtime dependencies in `src/tooljigi` outside `adapters/`. Never import a gate package (tool-rbac,
  tool-logger, ...) from tooljigi.
- Every failure path must deny. Add a test for it.
- Changes to combining rules or the gate contract must update `spec/decision-spec.md` and
  `spec/conformance.json` together.
- Before finishing: `uv run pytest` (100% coverage), `uv run ruff check src tests examples`, `uv run mypy`.
- Personal working notes go in `works/` (git-ignored), never in tracked files.
