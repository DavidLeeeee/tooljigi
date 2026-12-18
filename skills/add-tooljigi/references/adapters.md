# Adapters: full examples

## LangChain `create_agent` (LangChain v1)

```python
from langchain.agents import create_agent
from tooljigi.adapters.langchain import JigiMiddleware, checked_middleware

from jigi_setup import jigi

agent = create_agent(
    model,
    tools=[search_docs, get_user, update_user, delete_user],
    middleware=checked_middleware([JigiMiddleware(jigi)]),   # any other middleware goes BEFORE JigiMiddleware
)

def handle(request_user, text, conversation_id):
    with jigi.context(request_user, session=conversation_id):
        return agent.invoke({"messages": [("user", text)]})
```

The model is shown only the tools the caller may use, and every call is checked again right before it runs.
A middleware that only wraps model calls may come after `JigiMiddleware`; one that wraps tool calls may not.

## LangGraph `ToolNode`

```python
from langgraph.prebuilt import ToolNode
from tooljigi.adapters.langgraph import tool_node_kwargs

from jigi_setup import jigi

node = ToolNode(tools, **tool_node_kwargs(jigi))

with jigi.context(request_user):
    model_with_tools = llm.bind_tools(jigi.filter(tools))   # what the model may see
    graph.invoke(inputs, config={"configurable": {"thread_id": conversation_id}})
```

`tool_node_kwargs(jigi, context_from=lambda runtime: runtime.context)` reads the caller per call, but only
when the application (not the API client) fills `runtime.context`. On LangGraph Server, take the caller from
your authentication.

## FastMCP server

```python
from fastmcp import FastMCP
from tooljigi.adapters.fastmcp import JigiMiddleware

from jigi_setup import jigi

mcp = FastMCP("my-server")
mcp.add_middleware(JigiMiddleware(jigi, session_from=lambda ctx: conversation_id(ctx)))   # add it last
```

`tools/list` is filtered and every `tools/call` is checked. The caller is the verified `AccessToken`
(no token: no caller, so denied); `principal=` in `jigi_setup.py` turns the token into roles, for example from
its scopes or claims. FastMCP has no stable session id on stateless connections: pass `session_from=` if you
use tool-budget's session limits.

## No framework

```python
# tools.py: every tool function, in one module, each decorated
from jigi_setup import jigi

@jigi.protect
def delete_user(user_id: str) -> None: ...

@jigi.protect
async def fetch_page(url: str) -> str: ...
```

A denied call raises `tooljigi.ToolDenied` before the body runs. `@jigi.protect(on_deny="message")` returns a
message instead. To run a callable you did not decorate: `jigi.execute("delete_user", {"user_id": "u1"}, call)`.
Generators cannot be protected.

## Test: a denied call never runs

```python
import pytest
from tooljigi import Jigi, ToolDenied

def test_a_viewer_cannot_delete():
    ran = []
    jigi = Jigi(gates=[], config={"version": 1, "jigi": {"allow": ["search_docs"]}}, principal=lambda u: {"id": u, "roles": []})

    @jigi.protect
    def delete_user(user_id: str) -> None:
        ran.append(user_id)

    with jigi.context("viewer-1"), pytest.raises(ToolDenied):
        delete_user("u1")
    assert ran == []
```

In the real project, build the `Jigi` from `tooljigi.toml` the same way the app does, and call one tool as a
low-privilege user.
