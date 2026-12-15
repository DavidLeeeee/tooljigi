from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, ClassVar

import pytest

pytest.importorskip("langgraph")
pytest.importorskip("langchain")

from langchain.agents import create_agent
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from tooljigi import DEFAULT_DENY_MESSAGE, CallContext, FunctionGate, Jigi
from tooljigi.adapters.langchain import JigiMiddleware, tool_name
from tooljigi.adapters.langgraph import tool_node_kwargs

from ..conftest import roles_gate

RBAC = {"viewer": {"get_user", "search"}, "admin": {"get_user", "search", "delete_user"}}
RAN: list[str] = []


@tool
def get_user(uid: str) -> str:
    """Look up a user."""
    RAN.append("get_user")
    return f"user {uid}"


@tool
def search(q: str, limit: int = 10) -> str:
    """Search."""
    RAN.append("search")
    return f"{q}:{limit}"


@tool
def delete_user(uid: str) -> str:
    """Delete a user."""
    RAN.append("delete_user")
    return f"deleted {uid}"


TOOLS = [get_user, search, delete_user]
CALLS = AIMessage(
    content="",
    tool_calls=[
        {"name": "get_user", "args": {"uid": "1"}, "id": "c1"},
        {"name": "search", "args": {"q": "x", "limit": 50}, "id": "c2"},
        {"name": "delete_user", "args": {"uid": "1"}, "id": "c3"},
    ],
)


def cap(ctx: CallContext) -> Any:
    if ctx.args and ctx.args.get("limit", 0) > 5:
        return {"verdict": "modify", "args": {**ctx.args, "limit": 5}}
    return None


def make_jigi(**kwargs: Any) -> Jigi:
    return Jigi([roles_gate(RBAC), FunctionGate("cap", cap)], **kwargs)


@pytest.fixture(autouse=True)
def _reset() -> None:
    RAN.clear()


def graph(**kwargs: Any) -> Any:
    builder = StateGraph(MessagesState)
    builder.add_node("tools", ToolNode(TOOLS, **kwargs))
    builder.add_edge(START, "tools")
    builder.add_edge("tools", END)
    return builder.compile()


def results(state: dict[str, Any]) -> list[tuple[str | None, str, Any]]:
    return [(m.name, m.status, m.content) for m in state["messages"] if isinstance(m, ToolMessage)]


def test_tool_node_with_active_context() -> None:
    jigi = make_jigi()
    app = graph(**tool_node_kwargs(jigi))
    with jigi.context("viewer"):
        state = app.invoke({"messages": [CALLS]})
    assert results(state) == [
        ("get_user", "success", "user 1"),
        ("search", "success", "x:5"),
        ("delete_user", "error", DEFAULT_DENY_MESSAGE),
    ]
    assert sorted(RAN) == ["get_user", "search"]  # ToolNode runs calls in parallel


def test_tool_node_without_context_denies() -> None:
    app = graph(**tool_node_kwargs(make_jigi()))
    assert [r[1] for r in results(app.invoke({"messages": [CALLS]}))] == ["error"] * 3
    assert RAN == []


async def test_tool_node_async_with_approval() -> None:
    def ask(ctx: CallContext) -> Any:
        return {"verdict": "ask"} if ctx.tool == "delete_user" else None

    async def approve(ctx: CallContext, decision: Any) -> bool:
        return True

    jigi = Jigi([roles_gate(RBAC), FunctionGate("ask", ask)], approver=approve)
    app = graph(**tool_node_kwargs(jigi))
    async with jigi.acontext("admin"):
        state = await app.ainvoke({"messages": [CALLS]})
    assert [r[1] for r in results(state)] == ["success"] * 3


@dataclass
class Caller:
    roles: list[str] = field(default_factory=list)


class FakeModel(GenericFakeChatModel):
    bound: ClassVar[list[list[str]]] = []

    def bind_tools(self, tools: Any, **_: Any) -> Any:
        FakeModel.bound.append([str(tool_name(t)) for t in tools])
        return self


def agent(jigi: Jigi, **kwargs: Any) -> Any:
    FakeModel.bound = []
    model = FakeModel(messages=iter([CALLS, AIMessage(content="done")]))
    return create_agent(model, tools=TOOLS, middleware=[JigiMiddleware(jigi, **kwargs)], context_schema=Caller)


def test_agent_middleware_with_runtime_context() -> None:
    jigi = make_jigi(principal=lambda caller: caller.roles)
    app = agent(jigi, context_from=lambda runtime: runtime.context)
    state = app.invoke({"messages": [HumanMessage("hi")]}, context=Caller(roles=["viewer"]))
    assert FakeModel.bound[0] == ["get_user", "search"]
    assert [r[1] for r in results(state)] == ["success", "success", "error"]
    assert results(state)[1][2] == "x:5"


async def test_agent_middleware_async_paths() -> None:
    jigi = make_jigi(principal=lambda caller: caller.roles)
    app = agent(jigi, context_from=lambda runtime: runtime.context)
    state = await app.ainvoke({"messages": [HumanMessage("hi")]}, context=Caller(roles=["admin"]))
    assert FakeModel.bound[0] == ["get_user", "search", "delete_user"]
    assert [r[1] for r in results(state)] == ["success"] * 3

    plain = make_jigi(principal=lambda caller: caller.roles)
    app2 = agent(plain)
    async with plain.acontext(Caller(roles=["viewer"])):
        state = await app2.ainvoke({"messages": [HumanMessage("hi")]}, context=Caller())
    assert FakeModel.bound[0] == ["get_user", "search"]


def test_agent_middleware_sync_active_context() -> None:
    jigi = make_jigi(principal=lambda caller: caller.roles)
    app = agent(jigi)
    with jigi.context(Caller(roles=["viewer"])):
        state = app.invoke({"messages": [HumanMessage("hi")]}, context=Caller())
    assert [r[1] for r in results(state)] == ["success", "success", "error"]


def test_tool_name_and_validation() -> None:
    assert tool_name({"name": "web"}) == "web"
    assert tool_name({"type": "function", "function": {"name": "f"}}) == "f"
    assert tool_name({"type": "builtin"}) is None
    assert tool_name(get_user) == "get_user"
    with pytest.raises(TypeError):
        JigiMiddleware(object())  # type: ignore[arg-type]
    assert JigiMiddleware(make_jigi()).name == "JigiMiddleware"


def test_tool_node_denies_arguments_that_are_not_a_mapping() -> None:
    from langchain_core.messages import ToolCall
    from langgraph.prebuilt.tool_node import ToolCallRequest

    from tooljigi.adapters.langgraph import wrap_tool_call

    jigi = Jigi([FunctionGate("all", lambda c: {"verdict": "allow"})])
    ran: list[Any] = []
    call = ToolCall(name="search", args={"q": "x"}, id="c9")
    call["args"] = "rm -rf /"  # type: ignore[typeddict-item]
    request = ToolCallRequest(tool_call=call, tool=search, state={}, runtime=None)  # type: ignore[arg-type]
    message = wrap_tool_call(jigi)(request, lambda r: ran.append(r))
    assert isinstance(message, ToolMessage) and message.status == "error" and ran == []


def test_tool_node_body_denial_is_not_reported_as_this_calls_denial() -> None:
    from langgraph.prebuilt.tool_node import ToolCallRequest

    from tooljigi import ToolDenied
    from tooljigi.adapters.langgraph import wrap_tool_call

    jigi = Jigi(
        [FunctionGate("all", lambda c: {"verdict": "allow"} if c.tool != "inner" else {"verdict": "deny"})],
        allow_anonymous=True,
    )

    @jigi.protect
    def inner() -> None:
        return None

    def body(request: Any) -> Any:
        RAN.append("body")
        inner()

    request = ToolCallRequest(
        tool_call={"name": "search", "args": {"q": "x"}, "id": "c1"},
        tool=search,
        state={},
        runtime=None,  # type: ignore[arg-type]
    )
    with pytest.raises(ToolDenied):
        wrap_tool_call(jigi)(request, body)
    assert RAN == ["body"]


def test_tool_node_call_phase_gets_the_tool_object() -> None:
    seen: list[object] = []
    jigi = Jigi(
        [FunctionGate("look", lambda c: seen.append(c.meta.get("tool")) or {"verdict": "allow"})], allow_anonymous=True
    )
    app = graph(**tool_node_kwargs(jigi))
    app.invoke({"messages": [AIMessage(content="", tool_calls=[{"name": "search", "args": {"q": "x"}, "id": "c1"}])]})
    assert seen and getattr(seen[-1], "name", None) == "search"
