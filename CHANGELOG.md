# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes;
the Tool Call Decision Spec has its own version (currently 1).

## [Unreleased]

## [0.2.0] - 2026-12-14

### Added

- In the list phase gates get the tool object in `ctx.meta["tool"]`, so a gate can judge a tool by its
  definition (used by tool-locker).
- A gate with an `approve(ctx, decision)` method answers `ask` when no `approver=` is given, so an
  `[approve]` section in tooljigi.toml is enough (used by tool-approve). Two such gates are a `ConfigError`.
- `examples/all_gates.py`: every gate of the family in one chain.

### Fixed

- `filter` reads tool names from MCP and OpenAI-style dicts (`{"name": ...}`, `{"function": {"name": ...}}`);
  before, such tools were hidden because their name could not be read.

## [0.1.0] - 2026-12-14

### Added

- `Jigi`: chains gates and enforces them at three points - `filter` (tool list), `check` / `execute` /
  `aexecute` / `@protect` (right before a call) and `record` + sinks (after a call).
- Verdicts `allow`, `deny`, `ask`, `modify`, combined as deny > ask > modify > allow, default deny.
  Gates that raise or return unreadable values deny.
- Approval hook for `ask` (sync or async), argument rewriting for `modify`.
- `context` / `acontext` with sync or async principal resolvers; `Principal` with roles and a delegation chain.
- `tooljigi.toml` with a `[jigi]` section (allow list, kill switch) and one section per registered gate;
  unread sections are rejected.
- Built-in gates: `KillSwitch`, `AllowList`, and `FunctionGate` for plain functions.
- Adapters: FastMCP middleware, LangGraph `ToolNode` interceptors, LangChain `create_agent` middleware.
- Tool Call Decision Spec v1 (`spec/decision-spec.md`) with machine-readable conformance cases.

[Unreleased]: https://github.com/DavidLeeeee/tooljigi/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/DavidLeeeee/tooljigi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DavidLeeeee/tooljigi/releases/tag/v0.1.0
