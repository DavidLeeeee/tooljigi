# tooljigi

**The tool gatekeeper for AI agents.** *Jigi* (지기) means gatekeeper in Korean.
tooljigi chains small, independent gates (permissions, audit, budget, approval, ...) and enforces them on every tool call, in FastMCP, LangGraph and LangChain. Zero runtime dependencies.

[![PyPI](https://img.shields.io/pypi/v/tooljigi)](https://pypi.org/project/tooljigi/)
[![Python](https://img.shields.io/pypi/pyversions/tooljigi)](https://pypi.org/project/tooljigi/)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/DavidLeeeee/tooljigi/blob/main/LICENSE)

> **Try it without writing code: [tooljigi-playground](https://github.com/DavidLeeeee/tooljigi-playground).** A Windows app where an AI agent works on your PC through real tools (files, apps, web, a fake mailbox and bank) and a console shows how tooljigi decides every call.
> [Download the installer](https://github.com/DavidLeeeee/tooljigi-playground/releases/latest), add your API key (Anthropic, OpenAI or Google) in **Settings**, and ask the same thing as an intern and as a team lead. The key stays in Windows Credential Manager.

```bash
pip install tooljigi                  # core: standard library only
pip install "tooljigi[fastmcp]"       # + FastMCP middleware
pip install "tooljigi[langgraph]"     # + LangGraph ToolNode interceptors
pip install "tooljigi[langchain]"     # + LangChain create_agent middleware
pip install "tooljigi[rbac,logger]"   # + gates: rbac logger budget approve locker args identity delegate
pip install "tooljigi[secure]"        # recommended set: rbac + logger + locker + args
pip install "tooljigi[all]"           # every gate of the family
```

[한국어 README](https://github.com/DavidLeeeee/tooljigi/blob/main/README.ko.md)

## Why

Agent frameworks run any registered tool the model asks for. Telling the model "don't call `delete_user`" is a request, not a control. tooljigi puts a gate in front of every call, at three points:

1. **List** - the model only sees tools it may use.
2. **Call** - every call is checked right before the tool runs (`@protect`, `execute`, or an adapter). Even a tool the model was never shown does not run. *This is the security boundary.*
3. **After** - gates record what happened (usage, results) and sinks (audit logs, tracing) get every decision.

## Use only what you need

Every gate package works **on its own** - you do not need tooljigi to use tool-rbac. tooljigi is what you add when you want several gates together, one config file and one adapter per framework. Install the gates you want next to it, register them, and give each its section in `tooljigi.toml`:

| Package | Install | Register | Section | What it does |
| --- | --- | --- | --- | --- |
| [tool-rbac](https://pypi.org/project/tool-rbac/) 1.1+ | `pip install tool-rbac` | `gates=[RBACGate]` | `[rbac]` | Role-based allow/deny per tool |
| [tool-logger](https://pypi.org/project/tool-logger/) | `pip install tool-logger` | `sinks=[LoggerSink]` | `[logger]` | Tamper-evident audit log (hash chain, HMAC) |
| [tool-budget](https://pypi.org/project/tool-budget/) | `pip install tool-budget` | `gates=[BudgetGate]` | `[budget]` | Call, cost and token limits, loop detection |
| [tool-approve](https://pypi.org/project/tool-approve/) | `pip install tool-approve` | `gates=[ApprovalGate]` | `[approve]` | Human approval, signed approval tokens |
| [tool-locker](https://pypi.org/project/tool-locker/) | `pip install tool-locker` | `gates=[ToolLocker]` | `[locker]` | Lockfile for tool definitions (blocks poisoned tools) |
| [tool-args](https://pypi.org/project/tool-args/) | `pip install tool-args` | `gates=[ArgsGuard]` | `[args]` | Argument rules; SSRF and `../` blocked by default |
| [agent-card-verify](https://pypi.org/project/agent-card-verify/) | `pip install agent-card-verify` | `gates=[identity]` (instance) | `[identity]` | Pins MCP server keys and A2A Agent Cards |
| [tool-delegate](https://pypi.org/project/tool-delegate/) | `pip install tool-delegate` | `gates=[delegation]` (instance) | `[delegate]` | Agents hold only what they were delegated |
| [tool-policy-test](https://pypi.org/project/tool-policy-test/) | `pip install tool-policy-test` | - (CI) | - | Regression tests and diffs for permissions |

The same gates as extras: `pip install "tooljigi[rbac,logger]"`, the recommended set `tooljigi[secure]` (rbac, logger, locker, args), or `tooljigi[all]`.

Every section is in one commented, tested file: [`examples/tooljigi.full.toml`](https://github.com/DavidLeeeee/tooljigi/blob/main/examples/tooljigi.full.toml). Each package's README has the full list of its settings. Gates do **not** import tooljigi, and tooljigi does not import them: they connect through a small public contract, the [Tool Call Decision Spec](https://github.com/DavidLeeeee/tooljigi/blob/main/spec/decision-spec.md).

## Quick start

```python
from tool_rbac import RBACGate          # pip install tooljigi tool-rbac
from tooljigi import Jigi, ToolDenied

jigi = Jigi.from_file(
    "tooljigi.toml",
    gates=[RBACGate],
    principal=lambda user: {"id": user.id, "roles": user.roles},  # your app decides who the user is
)

@jigi.protect                       # every gate runs right before the body
def delete_user(user_id: str) -> None:
    ...

with jigi.context(current_user):    # one context per request (thread- and asyncio-safe)
    visible = jigi.filter(all_tools)    # (1) what the model may see
    delete_user("u1")                   # (2) raises ToolDenied unless allowed
```

`tooljigi.toml`:

```toml
version = 1                        # keep top-level keys above the first [table]

[jigi]
kill_switch_file = "STOP"          # create this file to stop every tool at once
kill_switch_env = "TOOLJIGI_STOP"  # or set this variable (both are always checked)

[rbac]                             # read by RBACGate; same format as tool-rbac.toml
tools = ["search_docs", "get_user", "delete_user"]
# policy = "tool-rbac.toml"        # or reuse an existing policy file instead of tools/roles

[rbac.roles.viewer]
allow = ["search_docs", "get_*"]

[rbac.roles.admin]
allow = ["*"]
```

No tool-rbac? `[jigi]` also takes a plain `allow = [...]` / `deny = [...]` list.

**Every call needs a known caller.** Outside `jigi.context(...)` a call is denied (`no_context`), and so is a caller the resolver returned as `None` (`no_principal`), whatever the gates say. An app without users says so: `Jigi(..., allow_anonymous=True)` lets the gates decide with `ctx.principal = None`.

## Where tooljigi goes: three places

tooljigi stays out of your tool code. You touch three places, once:

```toml
# ① tooljigi.toml — the rules
version = 1

[rbac]
tools = ["search_docs", "delete_user"]

[rbac.roles.viewer]
allow = ["search_docs"]

[rbac.roles.admin]
allow = ["*"]
```

```python
# ② jigi_setup.py — build the Jigi once
from tool_rbac import RBACGate
from tooljigi import Jigi

jigi = Jigi.from_file("tooljigi.toml", gates=[RBACGate], principal=lambda user: {"id": user.id, "roles": user.roles})
```

```python
# ③ attach it where tools run — the tools themselves stay plain
from tooljigi.adapters.langchain import JigiMiddleware

agent = create_agent(model, tools=[search_docs, delete_user], middleware=[JigiMiddleware(jigi)])

with jigi.context(current_user):          # who is asking, once per request
    agent.invoke({"messages": [("user", "delete user u1")]})   # a viewer's delete_user never runs
```

Other ways to do ③:

```python
ToolNode(tools, **tool_node_kwargs(jigi))      # LangGraph   (tooljigi.adapters.langgraph)
mcp.add_middleware(JigiMiddleware(jigi))       # FastMCP     (tooljigi.adapters.fastmcp; the caller comes from the access token)

@jigi.protect                                  # no framework: on each tool function
def delete_user(user_id: str) -> None: ...
```

| Attach with | Where | Good | Watch out |
| --- | --- | --- | --- |
| A framework adapter: `JigiMiddleware(jigi)` (FastMCP, LangChain) or `tool_node_kwargs(jigi)` (LangGraph) | One line in the framework setup | Every tool the framework runs is checked, including tools you add later; tool code stays unchanged | Only calls made through the framework are checked. If your own code calls a tool function directly, that call is not |
| `@jigi.protect` on each tool function (or `jigi.execute(...)`) | Each tool function | Works anywhere, no framework needed; also covers direct calls | A function without it is not checked: forget one and that tool is unprotected |

With a framework, use its adapter. Without one, protect every tool function, and keep them in one module so a missing decorator is easy to spot. To change who may do what, edit `tooljigi.toml`.

## Let your coding agent add it

tooljigi ships an [Agent Skill](https://github.com/DavidLeeeee/tooljigi/blob/main/skills/add-tooljigi/SKILL.md) that walks Claude Code, Codex, Cursor, GitHub Copilot, Gemini CLI and other agents through the three places above, then adds a permission test:

```bash
npx skills add DavidLeeeee/tooljigi --skill add-tooljigi
```

Then ask: *"Add tooljigi to this project."* No skill support? Paste this instead:

```text
Add tooljigi to this project so every tool call is checked right before it runs.
Follow https://github.com/DavidLeeeee/tooljigi/blob/main/llms.txt: rules in tooljigi.toml (roles in tool-rbac.toml),
one jigi_setup.py, one line where tools run, and jigi.context(user) per request.
Take roles from our authentication, never from the model. Show me the permission table before writing it,
and add a tool-policy-test table for the roles.
```

## Configuring the gates

- **Register a class, and tooljigi builds it from its section.** `gates=[RBACGate, BudgetGate]` reads `[rbac]` and `[budget]`.
- **Register an instance when your code talks to the gate**, and build it from the same section yourself. You need the `Delegation` object to call `delegate(...)`, and the `IdentityGate` object to call `refresh()` at startup:

  ```python
  import tomllib

  with open("tooljigi.toml", "rb") as f:
      config = tomllib.load(f)
  delegation = Delegation.from_config(config["delegate"])
  identity = IdentityGate.from_config(config["identity"])
  identity.refresh()                                   # contact every pinned peer once

  jigi = Jigi.from_file("tooljigi.toml", gates=[RBACGate, BudgetGate, identity, delegation], sinks=[LoggerSink])
  ```

  An instance is used as it is: tooljigi does not apply the section to it.
- **A section that nothing reads is an error**, so a typo like `[rbca]` stops your app from starting. Delete the sections of gates you do not register.
- **Paths:** `kill_switch_file` is relative to `tooljigi.toml`; paths in gate sections (`[logger] path`, `[locker] lockfile`, `[identity] known_agents`, `[rbac] policy`) are relative to the working directory.
- **Before the first run:** `tool-locker lock tools.json` creates the lockfile, and `agent-card-verify add NAME URL --tools "prefix_*"` pins each peer.
- **Approval:** `ApprovalGate` answers every `ask`, including the one tool-budget raises near a limit. Without it (and without `approver=`), `ask` is denied. `ask` never grants access on its own: some gate (for example `RBACGate`) must allow the call.
- **Versions:** tooljigi 1.0 works with tool-rbac 1.1.2+ (`RBACGate`) and the 1.0 releases of the other gate packages; the extras (`tooljigi[all]`, ...) install matching versions. A gate or sink from an older release (they have known bypasses) stops `Jigi(...)` with a `ConfigError`; `allow_old_gates=True` runs it anyway. Coming from 0.x: see [MIGRATING.md](https://github.com/DavidLeeeee/tooljigi/blob/main/MIGRATING.md).
- **Changing the policy:** tooljigi reads `tooljigi.toml` once. To apply a change, build a new `Jigi` (or restart); it keeps no decision cache. The kill switch is read on every call. tool-locker keeps a detected change until `reload()`.

## How decisions combine

Each gate returns `allow`, `deny`, `ask` (needs approval), `modify` (run with changed arguments) or nothing.

- **deny > ask > modify > allow.** A call needs at least one `allow` (or `modify`). **`ask` alone is denied**: it adds a condition (a human must approve) to a call some gate allowed, it never grants access.
- **After a `modify`, every gate checks the final arguments again**, so a gate that ran earlier cannot have approved arguments that are no longer the ones that run. A gate that changes them again is denied (`modify_unstable`). The approver and the tool get exactly the final arguments; an argument a gate removed is gone (`@protect` falls back to the parameter's default).
- A gate that raises or returns something unreadable denies. With no caller context, no known caller (unless `allow_anonymous=True`), no gate allowing, or a failing principal resolver, nothing runs.
- **After a human approves, every gate decides once more**, right before the call runs: a kill switch turned on, a role revoked or a lockfile changed during the wait stops the call. The approval covers the arguments and the gates that asked; if the arguments would now differ, or another gate asks, the call is denied (`changed_during_approval`).
- Gates see the call read-only, nested values included: every mapping (also `OrderedDict`, `defaultdict`, ...), list and set is a read-only copy (`args` is a read-only `dict`, so `json.dumps(ctx.args)` works; `meta` is read-only too). The tool gets its own writable copy of what the gates checked, with `@protect` as well, so a change another thread makes to the caller's objects after the check cannot reach it. The copy has plain types (`dict`, `list`, `set`; named tuples keep theirs); other objects are passed as they are.
- **tooljigi has no timeout.** A gate or approver that never returns blocks that call, which then never runs. Gates that use the network (webhooks, Redis, agent cards) need their own timeouts; the family's gates have them.
- Every decision carries a `trail`: each gate's answer in order (`allow`, `deny`, `ask`, `modify`, `abstain`, `error`), so an audit log shows *why* a call ran.

```python
def cap_limit(ctx):
    if ctx.args and ctx.args.get("limit", 0) > 5:
        return {"verdict": "modify", "args": {**ctx.args, "limit": 5}}

def risky(ctx):
    return {"verdict": "ask", "reason": "destructive"} if ctx.tool.startswith("delete_") else None

jigi = Jigi([RBACGate("tool-rbac.toml"), FunctionGate("cap", cap_limit), FunctionGate("risky", risky)],
            approver=lambda ctx, decision: ask_a_human(ctx))   # may be async
```

Without an approver, `ask` is denied. [tool-approve](https://pypi.org/project/tool-approve/) is a ready-made one (terminal, webhook, signed approval tokens).

Reasons tooljigi itself gives (`decision.gate == "tooljigi"`; gates have their own):

| Reason | Why the call was denied |
| --- | --- |
| `invalid_tool` / `invalid_args` | the tool name breaks the naming rules / the arguments are not a mapping |
| `no_context` / `no_principal` | the call ran outside `jigi.context(...)` / the caller is `None` (see `allow_anonymous`) |
| `principal_error` | the principal resolver failed |
| `gate_error` / `invalid_decision` | a gate raised / returned something that is not a decision |
| `no_gate_allowed` | no gate returned `allow` or `modify` |
| `modify_unstable` | after a `modify`, a gate changed the arguments again |
| `changed_during_approval` | after the approval the arguments would differ, or a gate that had not asked now asks |
| `kill_switch` | the kill switch is on |
| `approval_unavailable` / `approval_denied` / `approval_error` / `approval_needs_async` | no approver / the approver did not answer exactly `True` / it raised / it is async but the call is synchronous |

`str(ToolDenied)` names the gate and the reason: log it, but do not send it to the model or the end user (adapters send `deny_message`).

## Framework adapters

```python
# FastMCP: filters tools/list, checks every tools/call (principal gets the AccessToken by default)
from tooljigi.adapters.fastmcp import JigiMiddleware
mcp.add_middleware(JigiMiddleware(jigi, session_from=lambda ctx: conversation_id(ctx)))  # add it last

# LangChain create_agent: filters model tools, checks every call; JigiMiddleware goes LAST
from tooljigi.adapters.langchain import JigiMiddleware, checked_middleware
agent = create_agent(model, tools, middleware=checked_middleware([retry, JigiMiddleware(jigi)]))

# LangGraph ToolNode
from tooljigi.adapters.langgraph import tool_node_kwargs
node = ToolNode(tools, **tool_node_kwargs(jigi))
```

Refused calls reach the model as a plain "Permission denied" message that never reveals the rules. `modify` rewrites the arguments the tool receives. An error raised *inside* a tool (including a refusal of a nested protected call) is reported as that tool's error, never as "this call was denied": the tool did run. The same holds for `@jigi.protect(on_deny="message")`. If the FastMCP server cannot resolve which tool (or which version) a request names, the call is denied.

- **Order:** the gates must be the last thing before the tool. In LangChain a middleware listed after `JigiMiddleware` that wraps tool calls (`ToolRetryMiddleware`, an argument rewriter) would run the tool again, or with other arguments, unchecked; `checked_middleware([...])` raises if the order is wrong. In FastMCP add `JigiMiddleware` after middleware that changes requests.
- **The caller comes from your app, never from the model or the client's say-so.** FastMCP's default is the verified `AccessToken` (no token: no caller, so denied). LangGraph's `runtime.context` is filled by whoever invokes the graph: on LangGraph Server that is the API client, so take the caller from your authentication there.
- **Sessions:** tool-budget's session limits and repeat detection count per `ctx.session`. LangGraph and LangChain use the run's `thread_id` (or the session of the active `jigi.context`); `session_from=` picks another. FastMCP sets none by default, because `session_id` is new for every request on stateless connections: pass `session_from=` with an id your server controls. tool-budget denies a call that needs a session and has none (`budget_no_session`). A client that can pick its session id can start fresh sessions, so pair session limits with `user_max_*` limits.
- **Versions (FastMCP):** a call that names a version (`_meta.fastmcp.version`) is checked as that version, and pinned to it, so gates such as tool-locker judge exactly what runs.
- **Gates see raw arguments:** the model's arguments before the framework validates and converts them (pydantic may turn `"10"` into `10`, fill defaults). Gates that compare types or rely on defaults should judge the raw form (tool-args' number rule refuses strings).

## Sinks

A sink is a callable (or an object with `emit(event)`) that gets every decision and result. Tool results can hold secrets, so a sink receives them only if it sets `receives_results = True` (tool-logger does when `include_result = true`); gates' `record` always gets them. `filter()` reports only the tools it hid; pass `Jigi(..., list_events="all")` to log every list decision, or `"none"`.

## Writing a gate

Any object with a `check(ctx)` method is a gate. It may return `None`, a mapping like `{"verdict": "deny", "reason": "..."}`, or any object with a `verdict` attribute. (An object with only a boolean `allowed`, accepted by 0.x, is refused since 1.0: for tool-rbac register `RBACGate`.) `check` must not change anything: it can run for a dry check, for the tool list, twice for one call, and once more after an approval. Keep argument values out of reasons and exception messages: both reach logs and audit sinks (tooljigi logs a gate's exception type at ERROR and its text only at DEBUG). Optional:

- `name`, and `config_section` + `from_config(section)` to read its own `tooljigi.toml` section,
- `admit(ctx)`: runs once right before an allowed call runs; reserve here (it may still deny),
- `record(ctx, outcome)`: after the call (`outcome.ran` is `False` if another gate's `admit` stopped it, so release what you reserved),
- `approve(ctx, decision)`: answers `ask` when you pass no `approver=`.

`ctx.meta["tool"]` is the tool's definition (description, schema): in the list phase always, in the call phase when the adapter knows it. The FastMCP adapter gives the MCP wire form (what `tools/list` sends, as read-only data); LangGraph/LangChain give the tool object, which gates must not change.

`check()`, `is_allowed()` and `filter()` only decide: they do not ask for approval, reserve budget (`admit`) or record. Use them to show or plan; enforce with `@protect`, `execute`/`aexecute` or an adapter. `@protect` refuses generator functions (their body would run after the check, while being iterated).

```python
class OfficeHours:
    name = "office_hours"
    config_section = "office_hours"

    @classmethod
    def from_config(cls, section):
        return cls(section.get("tools", []))

    def __init__(self, tools):
        self.tools = set(tools)

    def check(self, ctx):
        if ctx.tool in self.tools and not is_office_hours():
            return {"verdict": "deny", "reason": "outside_office_hours"}
        return None
```

The [conformance cases](https://github.com/DavidLeeeee/tooljigi/blob/main/spec/conformance.json) let you verify a combiner in any language.

## Performance

What tooljigi itself adds per call, measured with `benchmarks/overhead.py` (Python 3.13, x86-64 Linux, a tool that does nothing):

| Gates | `check` | `execute` |
| --- | --- | --- |
| 1 (allow) | ~15 µs | ~22 µs |
| 8 (1 allow, 7 abstain) | ~15 µs | ~22 µs |
| `RBACGate` + `ArgsGuard` + `BudgetGate` | ~56 µs | ~91 µs |

A model round trip takes hundreds of milliseconds, so the gates are not what you will notice. Run the script on your own machine for your numbers.

## What tooljigi does not do

- **Authentication** - your app decides who the caller is.
- **Sandboxing** - gates run in your process; they stop model mistakes, prompt-injected tool misuse and developer slips, not malicious code. Use a sandbox for that.
- **Policy languages** - if you need Rego or Cedar, use OPA or Cedar (and call them from a gate).

## Security

Zero runtime dependencies, no `eval`/`pickle`/dynamic imports, no network access. Releases are built in GitHub Actions and published with PyPI Trusted Publishing and attestations. Report vulnerabilities privately - see [SECURITY.md](https://github.com/DavidLeeeee/tooljigi/blob/main/SECURITY.md).

## Stability

From 1.0.0 this package follows [Semantic Versioning](https://semver.org/). The public API is everything exported in `__all__`, plus the `tooljigi.toml` format, the gate contract ([spec](https://github.com/DavidLeeeee/tooljigi/blob/main/spec/decision-spec.md)) and the adapters. Breaking changes come only in a new major version; something to be removed first warns (`DeprecationWarning`) for at least one minor release. Security fixes go to the latest minor release, and for six months to the one before it (see [SECURITY.md](https://github.com/DavidLeeeee/tooljigi/blob/main/SECURITY.md)). Reason codes (the part of a reason before `:` or ` (`) are part of the API; the details after them are not.

## License

[Apache-2.0](https://github.com/DavidLeeeee/tooljigi/blob/main/LICENSE)
