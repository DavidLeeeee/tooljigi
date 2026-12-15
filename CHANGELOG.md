# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes;
the Tool Call Decision Spec has its own version (currently 1).

## [Unreleased]

## [0.3.0] - 2026-12-15

### Security

Fixes from a code review. Each one has a regression test; the rules are in the spec (revision 2).

- Tool names of 65-256 characters reached gates as `"<invalid>"`, so name rules, the kill switch and
  deny lists did not match them and the audit log lost the name. Gates now always get the real name.
- The approver saw the arguments from *before* a `modify`, so a human could approve values that were
  not the ones that ran. The approver now sees the final arguments.
- `ask` alone (for example tool-budget near a limit) let a call run after approval, with no gate ever
  granting access. A call now needs an `allow` (or `modify`); `ask` alone is denied (`no_gate_allowed`).
- After a `modify`, gates that ran earlier never saw the new arguments (an argument check could be
  bypassed by gate order). Every gate now checks the final arguments again; changing them again is
  denied (`modify_unstable`).
- `@protect` could not remove an argument with `modify`: the original value stayed. The body now gets
  exactly the final arguments (a removed parameter falls back to its default; a removed required one
  stops the call).
- A non-empty kill-switch variable hid the kill-switch file. Both are now always checked.
- `on_deny="message"`, the FastMCP and the LangGraph/LangChain adapters reported a `ToolDenied` raised
  *inside* a tool that already ran as "this call was denied". Only this call's refusal is now turned
  into the deny message.
- LangGraph/LangChain: tool-call arguments that are not a mapping were checked as `{}` while the tool
  got the originals. They are now denied (`invalid_args`).
- FastMCP: when resolving the real tool name failed, the call was judged by the requested alias. It is
  now denied.
- `check(principal=None)` and a resolver returning `None` produced an anonymous principal instead of
  "no caller"; an unusable `principal=` raised instead of denying (`principal_error`).
- The call context was read-only only at the top level; nested dicts, lists and sets were shared and
  writable between gates. Now read-only all the way down; the tool gets its own writable copy.

### Added

- Optional gate hook `admit(ctx)`: runs once right before an allowed call runs, may deny, and is where
  gates reserve (tool-budget 0.2 counts calls atomically here). `Outcome.ran` tells `record` a call was
  stopped after admission.
- `Decision.trail`: every gate's answer in order (`TrailEntry`), for audit logs.
- `execute(..., denied=fn)` / `aexecute(..., denied=fn)`: return `fn(decision)` instead of raising.
- `Jigi(list_events=...)`: `filter()` reports only hidden tools by default (`"all"` or `"none"`).
- Sinks get tool results only if they set `receives_results = True` (results may hold secrets).
- Property tests for the review's invariants, new conformance cases (`spec/conformance.json`
  revision 2) and shared tool-name cases (`spec/names.json`, also used by tool-rbac).

- Extras for every gate of the family: `rbac` (tool-rbac 1.1+), `logger`, `budget`, `approve`, `locker`, `args`,
  `identity` (agent-card-verify), `delegate`, plus the bundles `secure` (rbac, logger, locker, args) and `all`.
  `pip install tooljigi` alone still installs nothing else.
- README: how to install, register and configure every gate (class or instance, sections, paths, versions),
  and `examples/tooljigi.full.toml` with every section.
- Integration tests with the published gate packages (`tests/family`, dependency group `family`).

### Changed

- `examples/with_tool_rbac.py` and `examples/all_gates.py` use tool-rbac's `RBACGate`; `all_gates.py` now
  covers roles, arguments, budget, approval, lockfile, delegation and the signed log.
- A sync tool that needs approval inside a running event loop with an async approver is denied with
  `approval_needs_async` (was `approval_error`) and a log line saying how to fix it.
- Each `Jigi` keeps its caller in one module-level ContextVar instead of creating one per instance.
- `call` in `execute` gets a plain writable dict (was a read-only mapping).

### Deprecated

- Gate results with only a boolean `allowed` (no `verdict`) warn; a later version refuses them.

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

[Unreleased]: https://github.com/DavidLeeeee/tooljigi/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/DavidLeeeee/tooljigi/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/DavidLeeeee/tooljigi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DavidLeeeee/tooljigi/releases/tag/v0.1.0
