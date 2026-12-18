---
name: add-tooljigi
description: Adds tooljigi to a Python AI agent project so every tool call is checked right before it runs (role permissions, approval for risky tools, audit log, call budgets, argument limits such as path traversal and SSRF, kill switch) and the model only sees the tools its caller may use. Works with LangChain create_agent, LangGraph ToolNode, FastMCP servers and plain tool functions. Use when the user wants to restrict which users or agents may call which tools, require human approval for dangerous tools, log or audit tool calls, limit tool-call loops or cost, guard tool arguments, or mentions tooljigi, tool-rbac, tool gates or agent guardrails for tools.
license: Apache-2.0
compatibility: Python 3.11+ projects. Installs packages from PyPI (tooljigi, tool-rbac and optional gate packages).
metadata:
  author: DavidLeeeee
  version: "1.0"
  library: "tooljigi 1.0"
---

# Add tooljigi to an agent project

tooljigi puts small, independent **gates** in front of every tool call. The tool functions stay plain:
you touch three places, once.

1. `tooljigi.toml` (plus `tool-rbac.toml` for roles): the rules.
2. `jigi_setup.py`: builds one `Jigi`.
3. One line where tools run (the framework adapter), plus "who is asking" once per request.

Follow the steps in order. Do not edit tool bodies to add permission checks.

## Step 0: Look before writing

Find out, from the code:

- **Framework**: `create_agent` from `langchain.agents` (LangChain v1), `ToolNode` or `create_react_agent` (LangGraph), `FastMCP` (MCP server), or none.
- **Tools**: every tool name exactly as the model sees it (`@tool` name, function name, MCP tool name).
- **The caller**: where the app knows the authenticated user (session, request, access token). The caller must come from the app's own authentication, never from the model's output, tool arguments, or a value the client can set freely.
- **Single-user apps** (a CLI, a local script) have no caller: use `allow_anonymous=True` and say so to the user.

Then confirm with the user, as a short table, which roles exist and which tools each may call, and which tools need approval. Do not invent permissions. If the user has no preference, propose: read-only tools for everyone, writing tools for an editor role, destructive or money-moving tools for an admin role with approval.

## Step 1: Install

```bash
pip install "tooljigi[langchain]" tool-rbac     # or [langgraph], [fastmcp]; plain functions need no extra
```

With uv: `uv add "tooljigi[langchain]" tool-rbac`. Add `tool-policy-test` as a dev dependency. Optional gates: see [references/gates.md](references/gates.md).

## Step 2: The rules

Keep roles in `tool-rbac.toml` so `tool-policy-test` can test them on their own:

```toml
# tool-rbac.toml
version = 1
tools = ["search_docs", "get_user", "update_user", "delete_user"]   # every tool; an unlisted tool is always denied

[roles.viewer]
allow = ["search_docs", "get_*"]

[roles.editor]
inherits = ["viewer"]
allow = ["update_user"]

[roles.admin]
allow = ["*"]
```

```toml
# tooljigi.toml
version = 1                      # only `version` goes above the first [table]

[jigi]
kill_switch_file = "STOP"        # create this file to stop every tool at once (relative to this file)

[rbac]
policy = "tool-rbac.toml"        # relative to the working directory
```

Rules to keep in mind:

- `deny` beats `allow`; a call needs some gate to allow it.
- A section that no registered gate reads is an error: only add sections for gates you register.
- `ask` (approval) is denied unless an approval gate or `approver=` is configured.

## Step 3: Build the Jigi once (`jigi_setup.py`)

```python
from tool_rbac import RBACGate
from tooljigi import Jigi

def to_principal(user):
    """The app's authenticated user -> who tooljigi sees. Return None for "nobody"."""
    if user is None:
        return None
    return {"id": user.id, "roles": list(user.roles)}

jigi = Jigi.from_file("tooljigi.toml", gates=[RBACGate], principal=to_principal)
```

Adapt `to_principal` to the app's user object. Add more gates and the audit log here (see [references/gates.md](references/gates.md)).

## Step 4: Connect it where tools run

Pick the one that matches the framework. Full examples: [references/adapters.md](references/adapters.md).

```python
# LangChain create_agent: JigiMiddleware must be LAST; checked_middleware raises if it is not
from tooljigi.adapters.langchain import JigiMiddleware, checked_middleware
agent = create_agent(model, tools, middleware=checked_middleware([*existing_middleware, JigiMiddleware(jigi)]))

# LangGraph ToolNode
from tooljigi.adapters.langgraph import tool_node_kwargs
node = ToolNode(tools, **tool_node_kwargs(jigi))

# FastMCP: add it after any middleware that changes requests
from tooljigi.adapters.fastmcp import JigiMiddleware
mcp.add_middleware(JigiMiddleware(jigi))      # the caller is the verified AccessToken

# No framework: decorate EVERY tool function, and keep them in one module
@jigi.protect
def delete_user(user_id: str) -> None: ...
```

Then say who is asking, once per request (not needed for FastMCP, which reads the access token):

```python
with jigi.context(current_user, session=conversation_id):        # async: async with jigi.acontext(...)
    agent.invoke({"messages": [("user", text)]})
```

Outside a context every call is denied (`no_context`). LangGraph and LangChain use the run's `thread_id` as the session when none is given.

## Step 5: Test it

1. **Permission table** (`tests/roles.policytest.toml`), collected by pytest:

   ```toml
   policy = "../tool-rbac.toml"

   [[case]]
   name = "viewers only read"
   roles = ["viewer"]
   allow = ["search_docs", "get_user"]
   deny = ["update_user", "delete_user"]
   ```

2. **A denied call never runs**: see the test in [references/adapters.md](references/adapters.md#test-a-denied-call-never-runs).
3. Run the app once as a low-privilege user and ask for something it may not do: the model gets "Permission denied" and the tool body does not run.

## Do not

- Do not take roles from the model, tool arguments, prompts, or unauthenticated client input.
- Do not put a tool-call middleware after `JigiMiddleware` (retries, argument rewriters): it would run tools unchecked.
- Do not use `jigi.check()`, `is_allowed()` or `filter()` as the security boundary: they only decide. Enforce with an adapter, `@jigi.protect` or `jigi.execute(...)`.
- Do not use `allow_anonymous=True` in an app with several users.
- Do not put argument values in a custom gate's `reason` or exception text: they reach logs.

## Report back to the user

List the files you changed, the final permission table, how to change it (edit `tool-rbac.toml`, restart), how to stop everything (create the `STOP` file next to `tooljigi.toml`), and the test command (`pytest`).

To see decisions live before wiring a real app, the user can try [tooljigi-playground](https://github.com/DavidLeeeee/tooljigi-playground).
