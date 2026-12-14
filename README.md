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
pip install "tooljigi[rbac]"          # + tool-rbac (role-based permissions)
```

[한국어 README](README.ko.md)

## Why

Agent frameworks run any registered tool the model asks for. Telling the model "don't call `delete_user`" is a request, not a control. tooljigi puts a gate in front of every call, at three points:

1. **List** - the model only sees tools it may use.
2. **Call** - every call is checked right before the tool runs. Even a tool the model was never shown does not run. *This is the security boundary.*
3. **After** - gates record what happened (usage, results) and sinks (audit logs, tracing) get every decision.

## Use only what you need

Every gate package works **on its own** - you do not need tooljigi to use tool-rbac. tooljigi is what you add when you want several gates together, one config file and one adapter per framework.

| Package | What it does | Status |
| --- | --- | --- |
| [`tool-rbac`](https://pypi.org/project/tool-rbac/) | Role-based allow/deny per tool | 1.0 |
| [`tool-policy-test`](https://pypi.org/project/tool-policy-test/) | Regression tests and diffs for permissions | 0.1 |
| [`tool-logger`](https://pypi.org/project/tool-logger/) | Tamper-evident audit log: SHA-256 hash chain, HMAC signatures, verify CLI | 0.1 |
| [`tool-budget`](https://pypi.org/project/tool-budget/) | Call, cost and token limits per session and user, loop detection | 0.1 |
| [`tool-approve`](https://pypi.org/project/tool-approve/) | Human approval with approver roles and signed approval tokens | 0.1 |
| [`tool-locker`](https://pypi.org/project/tool-locker/) | Lockfile for MCP tool definitions; blocks changed (poisoned) tools | 0.1 |
| [`tool-args`](https://pypi.org/project/tool-args/) | Argument rules; SSRF and path traversal blocked by default | 0.1 |
| [`agent-card-verify`](https://pypi.org/project/agent-card-verify/) | Pins MCP server keys and A2A Agent Cards (known_hosts style) | 0.1 |
| [`tool-delegate`](https://pypi.org/project/tool-delegate/) | Agents hold only delegated tools; sub-agents never more than parents | 0.1 |

[`examples/all_gates.py`](examples/all_gates.py) wires them all together. Gates do **not** import tooljigi, and tooljigi does not import them: they connect through a small public contract, the [Tool Call Decision Spec](spec/decision-spec.md).

## Quick start

```python
from tool_rbac import ToolGuard
from tooljigi import FunctionGate, Jigi, ToolDenied

guard = ToolGuard.from_file("tool-rbac.toml", resolve_roles=lambda roles: roles)
rbac = FunctionGate("rbac", lambda ctx: guard.check(ctx.tool, roles=list(ctx.principal.roles) if ctx.principal else []))

jigi = Jigi.from_file(
    "tooljigi.toml",
    gates=[rbac],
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
allow = ["search_docs", "get_*"]   # optional built-in allow list
deny = ["get_secret"]
kill_switch_file = "STOP"          # create this file to stop every tool at once
kill_switch_env = "TOOLJIGI_STOP"  # or set this variable

# [budget]                         # each registered gate reads only its own section
```

A section no registered gate reads is an error, so a typo like `[rbca]` stops your app from starting.

## How decisions combine

Each gate returns `allow`, `deny`, `ask` (needs approval), `modify` (run with changed arguments) or nothing.

**deny > ask > modify > allow**, and **no allow at all = deny**. A gate that raises or returns something unreadable denies. With no caller context, no gate allows, or a failing principal resolver, nothing runs.

```python
def cap_limit(ctx):
    if ctx.args and ctx.args.get("limit", 0) > 5:
        return {"verdict": "modify", "args": {**ctx.args, "limit": 5}}

def risky(ctx):
    return {"verdict": "ask", "reason": "destructive"} if ctx.tool.startswith("delete_") else None

jigi = Jigi([rbac, FunctionGate("cap", cap_limit), FunctionGate("risky", risky)],
            approver=lambda ctx, decision: ask_a_human(ctx))   # may be async
```

Without an approver, `ask` is denied.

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

Refused calls reach the model as a plain "Permission denied" message that never reveals the rules. `modify` rewrites the arguments the tool receives.

## Writing a gate

Any object with a `check(ctx)` method is a gate. It may return `None`, a mapping like `{"verdict": "deny", "reason": "..."}`, or any object with a `verdict` (or a boolean `allowed`) attribute. Optional: `name`, `record(ctx, outcome)`, `approve(ctx, decision)` (answers `ask` when you pass no `approver=`), and `config_section` + `from_config(section)` to read its own `tooljigi.toml` section. In the list phase, `ctx.meta["tool"]` is the tool object itself (description, schema).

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
