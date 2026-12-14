# Contributing

Thanks for helping. A few rules keep tooljigi small and safe.

## Setup

```bash
uv sync            # .venv with dev and adapter-test dependencies
uv run pytest      # all tests (100% coverage required in CI)
uv run ruff check src tests examples && uv run ruff format src tests examples
uv run mypy        # strict
```

## Rules

- **No runtime dependencies.** The core imports only the standard library; CI fails otherwise.
  Framework code lives in `src/tooljigi/adapters/` behind optional extras.
- **Fail closed.** Every new path that can fail must deny.
- **Gates stay independent.** tooljigi must never import a gate package, and a gate must never need
  tooljigi. Anything both sides need goes into the [spec](spec/decision-spec.md), with conformance cases.
- **One adapter per framework.** A new gate never needs a new adapter.
- **Security fixes start with a failing test** that reproduces the bypass.

New gates and adapters: please open an issue first. Security issues: see [SECURITY.md](SECURITY.md).
