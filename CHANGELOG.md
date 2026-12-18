# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may contain breaking changes;
the Tool Call Decision Spec has its own version (currently 1.0).

## [Unreleased]

## [1.0.1] - 2026-12-18

### Fixed

- The `[locker]`, `[secure]` and `[all]` extras now install tool-locker 1.0.1. With tool-locker 1.0.0 the
  LangChain and LangGraph adapters could not be used together with `ToolLocker`: it could not read a
  LangChain tool's `args_schema` (a pydantic model class) and denied every call.

### Documentation

- README: "Where tooljigi goes: three places" (with a comparison of adapters and `@jigi.protect`),
  "Let your coding agent add it", and a link to [tooljigi-playground](https://github.com/DavidLeeeee/tooljigi-playground).
  Links are absolute so they also work on PyPI.
- Agent Skill [`add-tooljigi`](https://github.com/DavidLeeeee/tooljigi/blob/main/skills/add-tooljigi/SKILL.md)
  for coding agents (`npx skills add DavidLeeeee/tooljigi --skill add-tooljigi`), `context7.json`, and an
  updated `llms.txt`.

## [1.0.0] - 2026-12-15

Coming from 0.x: see [MIGRATING.md](MIGRATING.md).

### Security

Fixes from the 1.0.0 pre-release reviews (each has a regression test):

- **FastMCP versions:** a call naming a tool version (`_meta.fastmcp.version`) was checked against the
  newest version but ran the one requested, so gates such as tool-locker judged another definition.
  The adapter now looks up the requested version, checks it, and pins the call to exactly that version;
  an unreadable version is denied.
- **Approval waits:** a kill switch turned on, a revoked role or a changed lockfile while a human was
  approving did not stop the call. After an approval every gate decides once more; the call is denied
  if a gate now denies, the arguments would differ, or a new gate asks (`changed_during_approval`).
  `KillSwitch` also checks again in `admit`, right before the call.
- **Unknown callers:** with a gate that ignores the caller (`[jigi] allow`, `AllowList`, your own), a
  call outside `jigi.context(...)`, in a thread the context did not reach, or with a resolver returning
  `None` ran, although the README said nothing runs. Such calls are now denied (`no_context`,
  `no_principal`) unless `Jigi(allow_anonymous=True)`.
- **`@protect` and `self`/`cls`:** the first parameter of any function was left out of the arguments
  gates saw if it was named `self` or `cls`, so `def f(cls, ...)` hid `cls` from every rule. Only the
  receiver of a real method is left out now.
- **Containers of any type:** nested `OrderedDict`, `defaultdict`, `Counter`, `UserDict` and list or set
  subclasses reached gates writable and the tool as the caller's object. Every mapping, list and set is
  now frozen for gates and copied for the tool.
- **Generators:** `@protect` on a generator function checked when the generator was created and ran
  the body later, after the context, kill switch and budget had moved on. It is refused (`TypeError`).
- **`Decision` with a string verdict** made the combiner raise `AttributeError` (no audit event). The
  verdict is validated (`invalid_decision`), and `Decision("deny", ...)` is accepted.
- **Old gates:** gates and sinks from family releases with known bypasses are refused at start-up
  (`ConfigError`, or `allow_old_gates=True`).
- **Logs:** gate, approver, resolver and sink exceptions are logged with their type at ERROR and their
  text only at DEBUG, since the text may quote arguments.
- Top-level arguments reached gates as a `MappingProxyType`, which `json.dumps` cannot encode, so
  gates fell back to `repr` and the same call with its keys in another order looked new (tool-budget's
  `repeat_limit` was bypassed this way). `ctx.args` is now a read-only `dict` at every level.
- `ctx.meta` was a plain dict: a gate could change it for the next gates, and in the list phase change
  the tool definition the model then saw. It is read-only now (a dict tool definition is a frozen
  copy; `filter()` still returns the originals).
- `@protect` ran an unchanged call with the caller's own objects, so a change another thread made
  between the check and the call reached the body unchecked. The body now always gets a copy of
  what the gates saw.

### Changed (breaking)

- Calls with no known caller are denied (`no_context`, `no_principal`); `allow_anonymous=True` lets
  gates decide with `principal=None` as before.
- The FastMCP adapter gives gates the MCP wire form of the tool (`meta["tool"]` is a read-only dict),
  so a lockfile made from `tools/list` matches; the version is in `meta["tool_version"]`.
- The LangGraph/LangChain adapters set the session to the run's `thread_id` (unless the context set one).
- `@protect` refuses generator functions and checks a `self`/`cls` parameter of plain functions.
- A gate result with only a boolean `allowed` and no `verdict` is refused (`invalid_decision`); it was
  deprecated in 0.3. For tool-rbac register `RBACGate`.
- `Principal.of(None)` returns `None` ("no caller"), the meaning `None` has everywhere else, instead of
  an anonymous principal.
- The spec is now "Tool Call Decision Spec 1.0" (`conformance.json`: `"version": "1.0"`, no
  `revision`). Its context section says exactly what is read-only.

### Added

- `Jigi(allow_anonymous=..., allow_old_gates=...)`, `Jigi.session(id)`, `Jigi.current_session()`,
  `filter(definition=...)`.
- `session_from=` for all adapters; `tooljigi.adapters.langgraph.thread_id`;
  `tooljigi.adapters.langchain.checked_middleware` (raises if a middleware after `JigiMiddleware`
  wraps tool calls, which would bypass the gates).
- README: who supplies the caller and session, middleware order, raw arguments, no timeouts, policy
  reloads, `check()` only decides.
- The FastMCP and LangGraph/LangChain adapters pass the tool about to run as `ctx.meta["tool"]` in the
  call phase too, so tool-locker compares its definition right before the call.
- `benchmarks/overhead.py` and the numbers in the README (about 15-25 µs per call for tooljigi itself).
- A Stability section: from 1.0 the package follows Semantic Versioning.

### Changed

- The gate extras require the 1.0 versions of the gate packages, below 2 (`>=1.0.0,<2`; tool-rbac
  `>=1.1.2,<2`).
- SECURITY.md: the previous minor release also gets security fixes for six months; deprecation and
  Python support rules are written down. Reason codes are part of the API (listed in the README).

### Stability

From 1.0.0 this package follows Semantic Versioning; see "Stability" in the README.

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

[Unreleased]: https://github.com/DavidLeeeee/tooljigi/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/DavidLeeeee/tooljigi/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/DavidLeeeee/tooljigi/compare/v0.3.0...v1.0.0
[0.3.0]: https://github.com/DavidLeeeee/tooljigi/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/DavidLeeeee/tooljigi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DavidLeeeee/tooljigi/releases/tag/v0.1.0
