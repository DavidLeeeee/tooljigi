from __future__ import annotations

from typing import Any

import pytest

pytest.importorskip("fastmcp")

from fastmcp import Client, FastMCP
from fastmcp.exceptions import ToolError

from tooljigi import DEFAULT_DENY_MESSAGE, CallContext, Event, FunctionGate, Jigi
from tooljigi.adapters.fastmcp import JigiMiddleware, _canonical_name

from ..conftest import roles_gate

RBAC = {"viewer": {"get_user", "search"}, "admin": {"get_user", "search", "delete_user"}}


def cap_limit(ctx: CallContext) -> Any:
    if ctx.args and ctx.args.get("limit", 0) > 5:
        return {"verdict": "modify", "args": {**ctx.args, "limit": 5}}
    return None


def ask_delete(ctx: CallContext) -> Any:
    return {"verdict": "ask", "reason": "destructive"} if ctx.tool == "delete_user" else None


def server(jigi: Jigi, caller: dict[str, Any]) -> FastMCP:
    mcp = FastMCP("test")
    mcp.add_middleware(JigiMiddleware(jigi, context_from=lambda _ctx: caller["who"]))

    @mcp.tool
    def get_user(uid: str) -> str:
        return f"user {uid}"

    @mcp.tool
    def search(q: str, limit: int = 10) -> str:
        return f"{q}:{limit}"

    @mcp.tool
    def delete_user(uid: str) -> str:
        return f"deleted {uid}"

    return mcp


async def test_list_call_modify_and_ask() -> None:
    events: list[Event] = []
    caller: dict[str, Any] = {"who": {"id": "u1", "roles": ["viewer"]}}
    jigi = Jigi(
        [roles_gate(RBAC), FunctionGate("cap", cap_limit), FunctionGate("ask", ask_delete)],
        sinks=[events.append],
        approver=lambda ctx, d: ctx.principal is not None and ctx.principal.id == "boss",
    )
    async with Client(server(jigi, caller)) as client:
        assert sorted(t.name for t in await client.list_tools()) == ["get_user", "search"]
        assert (await client.call_tool("search", {"q": "x", "limit": 50})).data == "x:5"
        assert (await client.call_tool("search", {"q": "y"})).data == "y:10"
        with pytest.raises(ToolError, match="Permission denied"):
            await client.call_tool("delete_user", {"uid": "1"})

        caller["who"] = {"id": "admin1", "roles": ["admin"]}
        assert "delete_user" in [t.name for t in await client.list_tools()]  # ask stays visible
        result = await client.call_tool("delete_user", {"uid": "2"}, raise_on_error=False)
        assert result.is_error and result.content[0].text == DEFAULT_DENY_MESSAGE  # type: ignore[union-attr]

        caller["who"] = {"id": "boss", "roles": ["admin"]}
        assert (await client.call_tool("delete_user", {"uid": "3"})).data == "deleted 3"
    results = [e for e in events if e.kind == "result"]
    assert results and all(e.outcome is not None and e.outcome.ok for e in results)
    assert any(e.ctx.args == {"q": "x", "limit": 5} for e in results)


async def test_default_context_is_access_token() -> None:
    seen: list[object] = []

    def principal(token: Any) -> Any:
        seen.append(token)
        return None

    jigi = Jigi([roles_gate(RBAC)], principal=principal)
    mcp = FastMCP("t")
    mcp.add_middleware(JigiMiddleware(jigi))

    @mcp.tool
    def get_user(uid: str) -> str:
        return uid

    async with Client(mcp) as client:
        assert await client.list_tools() == []
        with pytest.raises(ToolError):
            await client.call_tool("get_user", {"uid": "1"})
    assert seen and all(t is None for t in seen)


async def test_async_context_from_and_protect_inside_tool() -> None:
    jigi = Jigi([roles_gate(RBAC)])

    async def context_from(_: Any) -> list[str]:
        return ["admin"]

    mcp = FastMCP("t")
    mcp.add_middleware(JigiMiddleware(jigi, context_from=context_from))

    @jigi.protect("delete_user")
    def _delete(uid: str) -> str:
        return f"deleted {uid}"

    @mcp.tool
    def delete_user(uid: str) -> str:
        return _delete(uid)

    async with Client(mcp) as client:
        assert (await client.call_tool("delete_user", {"uid": "9"})).data == "deleted 9"


async def test_tool_errors_are_recorded() -> None:
    events: list[Event] = []
    jigi = Jigi([FunctionGate("all", lambda c: {"verdict": "allow"})], sinks=[events.append], allow_anonymous=True)
    mcp = FastMCP("t")
    mcp.add_middleware(JigiMiddleware(jigi, context_from=lambda _: None))

    @mcp.tool
    def broken() -> str:
        raise ValueError("bad")

    async with Client(mcp) as client:
        result = await client.call_tool("broken", {}, raise_on_error=False)
    assert result.is_error
    outcomes = [e.outcome for e in events if e.kind == "result"]
    assert outcomes and outcomes[0] is not None and not outcomes[0].ok


def test_requires_a_jigi() -> None:
    with pytest.raises(TypeError):
        JigiMiddleware(object())  # type: ignore[arg-type]


class _Message:
    def __init__(self, name: str) -> None:
        self.name = name
        self.meta: Any = None


class _Ctx:
    def __init__(self, name: str, server: Any) -> None:
        self.message = _Message(name)
        self.fastmcp_context = None if server is None else type("C", (), {"fastmcp": server})()


class _Server:
    def __init__(self, by_name: Any = None, by_hash: Any = None, error: bool = False) -> None:
        self.by_name, self.by_hash, self.error = by_name, by_hash, error

    async def get_tool(self, name: str, version: Any = None) -> Any:
        if self.error:
            raise RuntimeError
        return self.by_name

    async def get_tool_by_hash(self, digest: str, local: str, version: Any = None) -> Any:
        return self.by_hash


class _Tool:
    def __init__(self, name: str) -> None:
        self.name = name


async def test_canonical_name() -> None:
    from fastmcp.server.providers.addressing import HASH_LENGTH, parse_hashed_backend_name

    assert await _canonical_name(_Ctx("x", None)) == "x"  # type: ignore[arg-type]
    assert await _canonical_name(_Ctx("alias", _Server(by_name=_Tool("real")))) == "real"  # type: ignore[arg-type]
    assert await _canonical_name(_Ctx("x", _Server(error=True))) == ""  # type: ignore[arg-type]  # lookup failed: denied
    assert await _canonical_name(_Ctx("x", _Server())) == "x"  # type: ignore[arg-type]
    candidates = [f"{'a' * HASH_LENGTH}_get_user", f"__{'a' * HASH_LENGTH}_get_user"]
    hashed = next(n for n in candidates if parse_hashed_backend_name(n) is not None)
    assert await _canonical_name(_Ctx(hashed, _Server(by_hash=_Tool("delete_user")))) == "delete_user"  # type: ignore[arg-type]


async def test_body_denial_is_not_reported_as_this_calls_denial() -> None:
    effects: list[str] = []
    jigi = Jigi(
        [FunctionGate("rule", lambda c: {"verdict": "deny"} if c.tool == "inner" else {"verdict": "allow"})],
        allow_anonymous=True,
    )
    mcp = FastMCP("t")
    mcp.add_middleware(JigiMiddleware(jigi, context_from=lambda _: None))

    @jigi.protect
    def inner() -> str:
        return "x"

    @mcp.tool
    def outer() -> str:
        effects.append("wrote")
        return inner()

    async with Client(mcp) as client:
        result = await client.call_tool("outer", {}, raise_on_error=False)
    assert result.is_error and effects == ["wrote"]
    assert result.content[0].text != DEFAULT_DENY_MESSAGE  # type: ignore[union-attr]


async def test_failed_lookup_is_denied() -> None:
    jigi = Jigi([FunctionGate("all", lambda c: {"verdict": "allow"})])
    mcp = FastMCP("t")
    mcp.add_middleware(JigiMiddleware(jigi, context_from=lambda _: None))

    @mcp.tool
    def ping() -> str:
        return "pong"

    async def broken(name: str, *args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("provider down")

    mcp.get_tool = broken  # type: ignore[method-assign]
    async with Client(mcp) as client:
        result = await client.call_tool("ping", {}, raise_on_error=False)
    assert result.is_error and result.content[0].text == DEFAULT_DENY_MESSAGE  # type: ignore[union-attr]


async def test_call_phase_gets_the_tool_object() -> None:
    seen: list[object] = []
    jigi = Jigi(
        [FunctionGate("look", lambda c: seen.append((c.phase, c.meta.get("tool"))) or {"verdict": "allow"})],
        allow_anonymous=True,
    )
    mcp = FastMCP("t")
    mcp.add_middleware(JigiMiddleware(jigi, context_from=lambda _: None))

    @mcp.tool
    def ping() -> str:
        return "pong"

    async with Client(mcp) as client:
        assert (await client.call_tool("ping", {})).data == "pong"
    calls = [tool for phase, tool in seen if phase == "call"]  # type: ignore[misc]
    assert len(calls) == 1 and isinstance(calls[0], dict) and calls[0]["name"] == "ping"  # the MCP wire form
