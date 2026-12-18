# AGENTS.md

Guidance for AI coding assistants working **on** or **with** tooljigi.

## Using tooljigi in an application

- Prefer `@jigi.protect` or a framework adapter; a direct tool call that skips both is not enforced.
- Open one `jigi.context(caller)` per request. Do not resolve roles from model output - only from the
  application's authenticated user.
- Do not add a gate that always returns `{"verdict": "allow"}` to "make it work": find which gate denies
  (`decision.gate`, `decision.reason`) and fix that rule.
- Keep top-level TOML keys (`version`) above the first `[table]`.
- Each gate package is installed separately and has its own section (table in README "Use only what you need";
  every section in `examples/tooljigi.full.toml`). Register a class to have tooljigi build it from its section;
  register an instance (built with `from_config` from the same section) when code must call it, e.g.
  `Delegation.delegate(...)` or `IdentityGate.refresh()`. An instance does not get the section applied.
- Delete sections of gates you do not register: an unread section is a startup error by design.

## Working on this repository

- No runtime dependencies in `src/tooljigi` outside `adapters/`. Never import a gate package (tool-rbac,
  tool-logger, ...) from tooljigi.
- Every failure path must deny. Add a test for it.
- Invariants with property tests (`tests/unit/test_invariants.py`): a valid name reaches gates unchanged; the tool
  runs with exactly the arguments the gates last saw; the approver sees exactly what runs. Keep them green.
- Tool-name rules are shared with tool-rbac through `spec/names.json`; change both packages together.
- Changes to combining rules or the gate contract must update `spec/decision-spec.md` and
  `spec/conformance.json` together.
- Before finishing: `uv run pytest` (100% coverage), `uv run ruff check src tests examples`, `uv run mypy`.
- `skills/add-tooljigi/`, `llms.txt` and `context7.json` teach other agents the public API: when the API, config keys
  or adapter usage change, update them in the same change.
- Personal working notes go in `works/` (git-ignored), never in tracked files.
