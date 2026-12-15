# tooljigi

**The tool gatekeeper for AI agents.** *Jigi* (지기) means gatekeeper in Korean.
tooljigi chains small, independent gates (permissions, audit, budget, approval, ...) and enforces them on every tool call, in FastMCP, LangGraph and LangChain. Zero runtime dependencies.

[![PyPI](https://img.shields.io/pypi/v/tooljigi)](https://pypi.org/project/tooljigi/)
[![Python](https://img.shields.io/pypi/pyversions/tooljigi)](https://pypi.org/project/tooljigi/)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

```bash
pip install tooljigi                  # core: standard library only
pip install "tooljigi[fastmcp]"       # + FastMCP middleware
pip install "tooljigi[langgraph]"     # + LangGraph ToolNode interceptors
pip install "tooljigi[langchain]"     # + LangChain create_agent middleware
pip install "tooljigi[rbac,logger]"   # + gates: rbac logger budget approve locker args identity delegate
pip install "tooljigi[secure]"        # recommended set: rbac + logger + locker + args
pip install "tooljigi[all]"           # every gate of the family
```

[한국어 README](README.ko.md)

## Why

Agent frameworks run any registered tool the model asks for. Telling the model "don't call `delete_user`" is a request, not a control. tooljigi puts a gate in front of every call, at three points:

1. **List** - the model only sees tools it may use.
2. **Call** - every call is checked right before the tool runs. Even a tool the model was never shown does not run. *This is the security boundary.*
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

Every section is in one commented, tested file: [`examples/tooljigi.full.toml`](examples/tooljigi.full.toml). Each package's README has the full list of its settings. Gates do **not** import tooljigi, and tooljigi does not import them: they connect through a small public contract, the [Tool Call Decision Spec](spec/decision-spec.md).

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
- **Versions:** `RBACGate` needs tool-rbac 1.1+. tool-locker and tool-approve need tooljigi 0.2+. With tooljigi 0.3, tool-budget 0.2+ counts calls atomically (no overshoot under concurrent calls) and tool-logger 0.2+ writes the decision trail and receives tool results only with `include_result = true`.

## How decisions combine

Each gate returns `allow`, `deny`, `ask` (needs approval), `modify` (run with changed arguments) or nothing.

- **deny > ask > modify > allow.** A call needs at least one `allow` (or `modify`). **`ask` alone is denied**: it adds a condition (a human must approve) to a call some gate allowed, it never grants access.
- **After a `modify`, every gate checks the final arguments again**, so a gate that ran earlier cannot have approved arguments that are no longer the ones that run. A gate that changes them again is denied (`modify_unstable`). The approver and the tool get exactly the final arguments; an argument a gate removed is gone (`@protect` falls back to the parameter's default).
- A gate that raises or returns something unreadable denies. With no caller context, no gate allows, or a failing principal resolver, nothing runs.
- Gates see the call read-only, nested values included; the tool gets its own writable copy.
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

## Framework adapters

```python
# FastMCP: filters tools/list, checks every tools/call (principal gets the AccessToken by default)
from tooljigi.adapters.fastmcp import JigiMiddleware
mcp.add_middleware(JigiMiddleware(jigi))

# LangChain create_agent: filters model tools, checks every call
from tooljigi.adapters.langchain import JigiMiddleware
agent = create_agent(model, tools, middleware=[JigiMiddleware(jigi, context_from=lambda rt: rt.context)])

# LangGraph ToolNode
from tooljigi.adapters.langgraph import tool_node_kwargs
node = ToolNode(tools, **tool_node_kwargs(jigi))
```

Refused calls reach the model as a plain "Permission denied" message that never reveals the rules. `modify` rewrites the arguments the tool receives. An error raised *inside* a tool (including a refusal of a nested protected call) is reported as that tool's error, never as "this call was denied": the tool did run. The same holds for `@jigi.protect(on_deny="message")`. If the FastMCP server cannot resolve which tool a request names, the call is denied.

## Sinks

A sink is a callable (or an object with `emit(event)`) that gets every decision and result. Tool results can hold secrets, so a sink receives them only if it sets `receives_results = True` (tool-logger does when `include_result = true`); gates' `record` always gets them. `filter()` reports only the tools it hid; pass `Jigi(..., list_events="all")` to log every list decision, or `"none"`.

## Writing a gate

Any object with a `check(ctx)` method is a gate. It may return `None`, a mapping like `{"verdict": "deny", "reason": "..."}`, or any object with a `verdict` attribute (an object with only a boolean `allowed` still works but is deprecated and warns). `check` must not change anything: it can run for a dry check, for the tool list, and twice for one call. Optional:

- `name`, and `config_section` + `from_config(section)` to read its own `tooljigi.toml` section,
- `admit(ctx)`: runs once right before an allowed call runs; reserve here (it may still deny),
- `record(ctx, outcome)`: after the call (`outcome.ran` is `False` if another gate's `admit` stopped it, so release what you reserved),
- `approve(ctx, decision)`: answers `ask` when you pass no `approver=`.

In the list phase, `ctx.meta["tool"]` is the tool object itself (description, schema).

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

The [conformance cases](spec/conformance.json) let you verify a combiner in any language.

## What tooljigi does not do

- **Authentication** - your app decides who the caller is.
- **Sandboxing** - gates run in your process; they stop model mistakes, prompt-injected tool misuse and developer slips, not malicious code. Use a sandbox for that.
- **Policy languages** - if you need Rego or Cedar, use OPA or Cedar (and call them from a gate).

## Security

Zero runtime dependencies, no `eval`/`pickle`/dynamic imports, no network access. Releases are built in GitHub Actions and published with PyPI Trusted Publishing and attestations. Report vulnerabilities privately - see [SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
