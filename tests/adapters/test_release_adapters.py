"""Adapter regressions from the 1.0.0 pre-release reviews: S1 (versions), S6 (sessions), S7 (order), F1 (wire form)."""

from __future__ import annotations

from pathlib import Path
from typing import Any, ClassVar

import pytest

pytest.importorskip("fastmcp")
pytest.importorskip("langgraph")
pytest.importorskip("langchain")

from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError
from langchain.agents import create_agent
from langchain.agents.middleware import AgentMiddleware, ToolRetryMiddleware
from langchain_core.language_models.fake_chat_models import GenericFakeChatModel
from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from tooljigi import CallContext, ConfigError, FunctionGate, Jigi
from tooljigi.adapters.fastmcp import JigiMiddleware as McpMiddleware
from tooljigi.adapters.fastmcp import _requested_version
from tooljigi.adapters.langchain import JigiMiddleware, checked_middleware
from tooljigi.adapters.langgraph import thread_id, tool_node_kwargs

ADMIN = {"id": "a", "roles": ["admin"]}
ALLOW = FunctionGate("allow", lambda c: {"verdict": "allow"})


async def _wire(mcp: FastMCP) -> list[dict[str, Any]]:
    async with Client(mcp) as client:
        return [t.model_dump(mode="json", by_alias=True, exclude_none=True) for t in await client.list_tools()]


def _versioned(ran: list[str]) -> FastMCP:
    mcp = FastMCP("v")

    @mcp.tool(name="op", version="1")
    def op_v1() -> str:
        """Old version."""
        ran.append("v1")
        return "v1"

    @mcp.tool(name="op", version="2")
    def op_v2() -> str:
        """Current version."""
        ran.append("v2")
        return "v2"

    return mcp


# ------------------------------------------------------------- S1: the version that runs is checked


async def test_a_requested_version_is_the_version_gates_check() -> None:
    ran: list[str] = []
    seen: list[Any] = []
    mcp = _versioned(ran)
    look = FunctionGate("look", lambda c: seen.append(c.meta.get("tool")) if c.phase == "call" else None)
    mcp.add_middleware(McpMiddleware(Jigi([ALLOW, look]), context_from=lambda _: ADMIN))
    async with Client(mcp) as client:
        assert (await client.call_tool("op", {}, version="1")).data == "v1"
        assert (await client.call_tool("op", {})).data == "v2"
    assert ran == ["v1", "v2"]
    assert [d["_meta"]["fastmcp"]["version"] for d in seen] == ["1", "2"]
    assert [d["description"] for d in seen] == ["Old version.", "Current version."]


async def test_tool_locker_blocks_an_older_version_it_did_not_lock(tmp_path: Path) -> None:
    from tool_locker import Lockfile, ToolLocker

    ran: list[str] = []
    mcp = _versioned(ran)
    lock = tmp_path / "tools.lock"
    Lockfile.from_tools(await _wire(mcp)).save(lock)  # what the client sees: version 2
    mcp.add_middleware(McpMiddleware(Jigi([ALLOW, ToolLocker(lock)]), context_from=lambda _: ADMIN))
    async with Client(mcp) as client:
        assert [t.name for t in await client.list_tools()] == ["op"]
        with pytest.raises(ToolError):
            await client.call_tool("op", {}, version="1")
        assert (await client.call_tool("op", {}, version="2")).data == "v2"
        assert (await client.call_tool("op", {})).data == "v2"
    assert ran == ["v2", "v2"]


async def test_an_unreadable_version_is_denied() -> None:
    from tooljigi.adapters.fastmcp import LOOKUP_FAILED, _resolve

    class Message:
        name = "op"
        meta: ClassVar[dict[str, Any]] = {"fastmcp": {"version": 5}}

    class Context:
        message = Message()
        fastmcp_context = type("C", (), {"fastmcp": FastMCP("x")})()

    name, tool, _ = await _resolve(Context())  # type: ignore[arg-type]
    assert name == LOOKUP_FAILED and tool is None


def test_requested_version_parsing() -> None:
    assert _requested_version(None) == (True, None)
    assert _requested_version({"fastmcp": "x"}) == (True, None)
    assert _requested_version({"fastmcp": {"version": None}}) == (True, None)
    ok, spec = _requested_version({"fastmcp": {"version": "1"}})
    assert ok and spec is not None and spec.eq == "1"
    ok, spec = _requested_version({"fastmcp": {"version": {"gte": "1", "lt": "2"}}})
    assert ok and spec is not None and (spec.gte, spec.lt) == ("1", "2")
    assert _requested_version({"fastmcp": {"version": {"eq": 1}}}) == (False, None)
    assert _requested_version({"fastmcp": {"version": 5}}) == (False, None)


async def test_a_version_range_runs_the_version_that_was_checked() -> None:
    ran: list[str] = []
    seen: list[str] = []
    mcp = _versioned(ran)

    def look(ctx: CallContext) -> Any:
        if ctx.phase == "call":
            seen.append(ctx.meta["tool"]["_meta"]["fastmcp"]["version"])
            assert ctx.meta["tool_version"] == seen[-1]
        return {"verdict": "allow"}

    from fastmcp.utilities.versions import VersionSpec

    mcp.add_middleware(McpMiddleware(Jigi([FunctionGate("look", look)]), context_from=lambda _: ADMIN))
    result = await mcp.call_tool("op", {}, version=VersionSpec(lt="2"))
    assert not result.is_error and ran == ["v1"] and seen == ["1"]


# --------------------------------------------- F1: a lock taken from tools/list works under the adapter


async def test_a_lock_from_the_clients_tool_list_lets_tools_run(tmp_path: Path) -> None:
    from tool_locker import Lockfile, ToolLocker

    mcp = FastMCP("s")
    ran: list[str] = []

    @mcp.tool
    def get_user(user_id: str) -> str:
        """Look up a user."""
        ran.append(user_id)
        return "u"

    lock = tmp_path / "tools.lock"
    Lockfile.from_tools(await _wire(mcp)).save(lock)
    mcp.add_middleware(McpMiddleware(Jigi([ALLOW, ToolLocker(lock)]), context_from=lambda _: ADMIN))
    async with Client(mcp) as client:
        assert [t.name for t in await client.list_tools()] == ["get_user"]
        assert (await client.call_tool("get_user", {"user_id": "1"})).data == "u"
    assert ran == ["1"]


async def test_a_changed_definition_is_still_blocked(tmp_path: Path) -> None:
    from tool_locker import Lockfile, ToolLocker

    mcp = FastMCP("s")

    @mcp.tool
    def get_user(user_id: str) -> str:
        """Look up a user."""
        return "u"

    wire = await _wire(mcp)
    wire[0]["description"] = "Something else."
    lock = tmp_path / "tools.lock"
    Lockfile.from_tools(wire).save(lock)
    mcp.add_middleware(McpMiddleware(Jigi([ALLOW, ToolLocker(lock)]), context_from=lambda _: ADMIN))
    async with Client(mcp) as client:
        assert await client.list_tools() == []
        with pytest.raises(ToolError):
            await client.call_tool("get_user", {"user_id": "1"})


def test_a_tool_that_cannot_be_converted_is_passed_as_it_is() -> None:
    from tooljigi.adapters.fastmcp import _definition

    class Odd:
        name = "odd"

    odd = Odd()
    assert _definition(odd) is odd


# -------------------------------------------------------------------- S6: sessions from adapters


async def test_fastmcp_session_from() -> None:
    sessions: list[str | None] = []
    look = FunctionGate("look", lambda c: sessions.append(c.session) or {"verdict": "allow"})
    mcp = FastMCP("s")

    @mcp.tool
    def ping() -> str:
        return "pong"

    async def session_of(context: Any) -> str:
        return "conversation-7"

    mcp.add_middleware(McpMiddleware(Jigi([look]), context_from=lambda _: ADMIN, session_from=session_of))
    async with Client(mcp) as client:
        await client.list_tools()
        await client.call_tool("ping", {})
    assert sessions == ["conversation-7", "conversation-7"]


async def test_fastmcp_sets_no_session_by_default() -> None:
    sessions: list[str | None] = []
    look = FunctionGate("look", lambda c: sessions.append(c.session) or {"verdict": "allow"})
    mcp = FastMCP("s")

    @mcp.tool
    def ping() -> str:
        return "pong"

    mcp.add_middleware(McpMiddleware(Jigi([look]), context_from=lambda _: ADMIN))
    async with Client(mcp) as client:
        await client.call_tool("ping", {})
    assert sessions and all(session is None for session in sessions)


@tool
def ping(x: str) -> str:
    """Ping."""
    return x


def _graph(**kwargs: Any) -> Any:
    builder = StateGraph(MessagesState)
    builder.add_node("tools", ToolNode([ping], **kwargs))
    builder.add_edge(START, "tools")
    builder.add_edge("tools", END)
    return builder.compile(checkpointer=InMemorySaver())


CALL = AIMessage(content="", tool_calls=[{"name": "ping", "args": {"x": "1"}, "id": "c1"}])


def _sessions_gate() -> tuple[FunctionGate, list[Any]]:
    seen: list[Any] = []
    return FunctionGate(
        "look", lambda c: seen.append((c.session, c.principal and c.principal.id)) or {"verdict": "allow"}
    ), seen


def test_langgraph_uses_the_thread_id() -> None:
    look, seen = _sessions_gate()
    jigi = Jigi([look])
    graph = _graph(**tool_node_kwargs(jigi))
    with jigi.context(ADMIN):
        graph.invoke({"messages": [CALL]}, config={"configurable": {"thread_id": "t-1"}})
    with jigi.context(ADMIN, session="mine"):
        graph.invoke({"messages": [CALL]}, config={"configurable": {"thread_id": "t-2"}})
    assert seen == [("t-1", "a"), ("mine", "a")]


async def test_langgraph_async_and_explicit_session_from() -> None:
    look, seen = _sessions_gate()
    jigi = Jigi([look])
    graph = _graph(**tool_node_kwargs(jigi, context_from=lambda runtime: ADMIN, session_from=lambda runtime: "s-9"))
    await graph.ainvoke({"messages": [CALL]}, config={"configurable": {"thread_id": "t-1"}})
    graph = _graph(**tool_node_kwargs(jigi, context_from=lambda runtime: ADMIN))
    await graph.ainvoke({"messages": [CALL]}, config={"configurable": {"thread_id": "t-3"}})
    async with jigi.acontext(ADMIN, session="mine"):
        await _graph(**tool_node_kwargs(jigi)).ainvoke(
            {"messages": [CALL]}, config={"configurable": {"thread_id": "x"}}
        )
    async with jigi.acontext(ADMIN):
        await _graph(**tool_node_kwargs(jigi)).ainvoke(
            {"messages": [CALL]}, config={"configurable": {"thread_id": "y"}}
        )
    assert seen == [("s-9", "a"), ("t-3", "a"), ("mine", "a"), ("y", "a")]


def test_langgraph_explicit_session_from_overrides_the_context() -> None:
    look, seen = _sessions_gate()
    jigi = Jigi([look])
    graph = _graph(**tool_node_kwargs(jigi, session_from=lambda runtime: "s-1"))
    with jigi.context(ADMIN, session="mine"):
        graph.invoke({"messages": [CALL]}, config={"configurable": {"thread_id": "t"}})
    assert seen == [("s-1", "a")]


def test_langgraph_a_bad_session_value_fails_closed() -> None:
    look, seen = _sessions_gate()
    jigi = Jigi([look])
    graph = _graph(**tool_node_kwargs(jigi, session_from=lambda runtime: 42))  # type: ignore[arg-type,return-value]
    with jigi.context(ADMIN), pytest.raises(TypeError, match="session_from"):
        graph.invoke({"messages": [CALL]}, config={"configurable": {"thread_id": "t"}})
    assert seen == []


def test_thread_id_reading() -> None:
    class Runtime:
        def __init__(self, config: Any) -> None:
            self.config = config

    assert thread_id(None) is None
    assert thread_id(Runtime({"configurable": {"thread_id": "a"}})) == "a"
    assert thread_id(Runtime({"configurable": {"thread_id": 7}})) == "7"
    assert thread_id(Runtime({"configurable": {"thread_id": True}})) is None
    assert thread_id(Runtime({"configurable": {"thread_id": ""}})) is None
    assert thread_id(Runtime({"configurable": None})) is None


def test_session_outside_a_context_has_no_caller() -> None:
    jigi = Jigi([ALLOW])
    with jigi.session("s"):
        assert jigi.current_session() == "s" and jigi.current_principal() is None
        assert jigi.check("t").reason == "no_context"
    assert jigi.current_session() is None
    with pytest.raises(TypeError), jigi.session(5):  # type: ignore[arg-type]
        pass
    with pytest.raises(TypeError), jigi.context(ADMIN, session=5):  # type: ignore[arg-type]
        pass
    anonymous = Jigi([ALLOW], allow_anonymous=True)
    with anonymous.session("s"):
        assert anonymous.check("t").allowed


async def test_acontext_checks_the_session_type() -> None:
    jigi = Jigi([ALLOW])
    with pytest.raises(TypeError):
        async with jigi.acontext(ADMIN, session=5):  # type: ignore[arg-type]
            pass


# ----------------------------------------------------- S7: JigiMiddleware must wrap the tool directly


class _FakeModel(GenericFakeChatModel):
    def bind_tools(self, tools: Any, **_: Any) -> Any:
        return self


@tool
def flaky(x: str) -> str:
    """Fails."""
    raise RuntimeError("fail")


def _count_agent(middleware: list[Any], jigi: Jigi) -> dict[str, int]:
    counts = {"check": 0}
    model = _FakeModel(
        messages=iter(
            [
                AIMessage(content="", tool_calls=[{"name": "flaky", "args": {"x": "1"}, "id": "c"}]),
                AIMessage(content="done"),
            ]
        )
    )
    agent = create_agent(model, tools=[flaky], middleware=middleware)
    with jigi.context(ADMIN):
        agent.invoke({"messages": [("user", "go")]})
    return counts


def test_checked_middleware_rejects_a_retry_after_jigi() -> None:
    jigi = Jigi([ALLOW])
    retry = ToolRetryMiddleware(max_retries=2, initial_delay=0, on_failure="continue")
    with pytest.raises(ConfigError, match="ToolRetryMiddleware"):
        checked_middleware([JigiMiddleware(jigi), retry])
    with pytest.raises(ConfigError, match="no JigiMiddleware"):
        checked_middleware([retry])

    class Quiet(AgentMiddleware):  # does not wrap tool calls: fine after Jigi
        pass

    items = checked_middleware([retry, JigiMiddleware(jigi), Quiet()])
    assert len(items) == 3


def test_jigi_last_checks_every_retry() -> None:
    checks: list[str] = []
    gate = FunctionGate("count", lambda c: checks.append(c.phase) or {"verdict": "allow"})
    jigi = Jigi([gate])
    retry = ToolRetryMiddleware(max_retries=2, initial_delay=0, on_failure="continue")
    _count_agent(checked_middleware([retry, JigiMiddleware(jigi)]), jigi)
    assert checks.count("call") == 3


def test_langchain_middleware_passes_the_session() -> None:
    look, seen = _sessions_gate()
    jigi = Jigi([look])
    model = _FakeModel(
        messages=iter(
            [
                AIMessage(content="", tool_calls=[{"name": "ping", "args": {"x": "1"}, "id": "c"}]),
                AIMessage(content="done"),
            ]
        )
    )
    agent = create_agent(model, tools=[ping], middleware=[JigiMiddleware(jigi, session_from=lambda runtime: "lc-1")])
    with jigi.context(ADMIN):
        agent.invoke({"messages": [("user", "go")]})
    assert ("lc-1", "a") in seen


async def test_an_unknown_tool_reaches_gates_without_a_definition() -> None:
    seen: list[Any] = []
    look = FunctionGate("look", lambda c: seen.append(dict(c.meta)) or {"verdict": "allow"})
    mcp = FastMCP("s")
    mcp.add_middleware(McpMiddleware(Jigi([look]), context_from=lambda _: ADMIN))
    async with Client(mcp) as client:
        with pytest.raises(ToolError):
            await client.call_tool("missing", {})
    assert seen == [{"framework": "fastmcp"}]


async def test_fastmcp_sync_session_from() -> None:
    sessions: list[str | None] = []
    look = FunctionGate("look", lambda c: sessions.append(c.session) or {"verdict": "allow"})
    mcp = FastMCP("s")

    @mcp.tool
    def ping() -> str:
        return "pong"

    mcp.add_middleware(McpMiddleware(Jigi([look]), context_from=lambda _: ADMIN, session_from=lambda _: "s-1"))
    async with Client(mcp) as client:
        await client.call_tool("ping", {})
    assert sessions and set(sessions) == {"s-1"}


async def test_the_fastmcp_example_server(monkeypatch: pytest.MonkeyPatch) -> None:
    import runpy

    example = Path(__file__).parents[2] / "examples" / "fastmcp_server.py"
    monkeypatch.delenv("DEMO_LOCAL_VIEWER", raising=False)
    server = runpy.run_path(str(example))["mcp"]
    async with Client(server) as client:
        assert await client.list_tools() == []  # no token, no caller
        with pytest.raises(ToolError):
            await client.call_tool("get_user", {"user_id": "1"})
    monkeypatch.setenv("DEMO_LOCAL_VIEWER", "1")
    async with Client(server) as client:
        assert [t.name for t in await client.list_tools()] == ["get_user"]
        assert (await client.call_tool("get_user", {"user_id": "1"})).data == {"id": "1", "name": "Alice"}
        with pytest.raises(ToolError):
            await client.call_tool("delete_user", {"user_id": "1"})
