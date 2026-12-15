from __future__ import annotations

import asyncio
import logging
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any, ClassVar

import pytest

from tooljigi import (
    DEFAULT_DENY_MESSAGE,
    CallContext,
    ConfigError,
    Decision,
    Event,
    FunctionGate,
    Jigi,
    Outcome,
    Principal,
    ToolDenied,
    Verdict,
)

from ..conftest import gate, roles_gate

RBAC = {"viewer": {"get_user"}, "admin": {"get_user", "delete_user", "query_db"}}


def jigi(*gates: object, **kwargs: Any) -> Jigi:
    return Jigi(gates or (roles_gate(RBAC),), **kwargs, allow_anonymous=True)


# --------------------------------------------------------------- construction


class ConfiguredGate:
    """A gate class built from its own config section."""

    config_section = "demo"

    def __init__(self, allow: list[str]) -> None:
        self.allow = allow

    @classmethod
    def from_config(cls, section: Mapping[str, Any]) -> ConfiguredGate:
        return cls(list(section.get("allow", [])))

    def check(self, ctx: CallContext) -> Any:
        return {"verdict": "allow"} if ctx.tool in self.allow else None


class PlainGate:
    def check(self, ctx: CallContext) -> Any:
        return {"verdict": "allow"}


class ClassSink:
    config_section = "audit"
    events: ClassVar[list[Event]] = []

    @classmethod
    def from_config(cls, section: Mapping[str, Any]) -> ClassSink:
        return cls()

    def emit(self, event: Event) -> None:
        ClassSink.events.append(event)


def test_gate_classes_get_their_config_section() -> None:
    j = Jigi.from_dict(
        {"version": 1, "demo": {"allow": ["x"]}, "audit": {}, "jigi": {"allow": ["y"]}},
        gates=[ConfiguredGate, PlainGate],
        sinks=[ClassSink],
        allow_anonymous=True,
    )
    assert j.gates == ("ConfiguredGate", "PlainGate", "allowlist")
    ClassSink.events.clear()
    assert j.check("x", principal=None).gate == "ConfiguredGate"
    assert ClassSink.events and ClassSink.events[0].kind == "decision"


def test_unclaimed_section_is_an_error() -> None:
    with pytest.raises(ConfigError, match=r"\['rbca'\]"):
        Jigi.from_dict({"version": 1, "rbca": {}}, gates=[PlainGate])


def test_from_file_and_kill_switch_first(tmp_path: Path) -> None:
    path = tmp_path / "tooljigi.toml"
    path.write_text('version = 1\n[jigi]\nkill_switch_file = "STOP"\n')
    j = Jigi.from_file(path, gates=[PlainGate], allow_anonymous=True)
    assert j.gates == ("kill_switch", "PlainGate")
    assert j.check("x").allowed
    (tmp_path / "STOP").write_text("")
    assert j.check("x").reason == "kill_switch"


def test_constructor_validation(caplog: pytest.LogCaptureFixture) -> None:
    with pytest.raises(TypeError, match="principal"):
        Jigi(principal="x")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="approver"):
        Jigi(approver="x")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="on_deny"):
        Jigi(on_deny="ignore")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match="not a sink"):
        Jigi(sinks=[42])
    with caplog.at_level(logging.WARNING, logger="tooljigi"):
        empty = Jigi(allow_anonymous=True)
    assert "no gates registered" in caplog.text
    assert empty.check("x").reason == "no_gate_allowed"
    assert "Jigi(gates=[]" in repr(empty)


# -------------------------------------------------------------------- context


def test_context_and_principal_resolution() -> None:
    j = jigi(principal=lambda user: user["roles"])
    assert j.current_principal() is None
    with j.context({"roles": ["viewer"]}, session="s1"):
        assert j.current_principal() == Principal(roles=("viewer",))
        events: list[CallContext] = []
        probe = Jigi([gate("probe", lambda ctx: events.append(ctx))], allow_anonymous=True)
        probe.check("x")  # another Jigi has its own context
        assert events[0].principal is None
        d = j.check("get_user")
        assert d.allowed and d.reason == "viewer.allow"
        assert not j.check("delete_user").allowed
    assert j.current_principal() is None
    assert j.check("get_user").reason == "no_role"


def test_session_and_meta_reach_gates() -> None:
    seen: list[CallContext] = []
    j = Jigi([gate("probe", lambda ctx: seen.append(ctx) or {"verdict": "allow"})])
    with j.context("admin", session="abc"):
        j.check("t", {"a": 1}, meta={"k": "v"})
    assert seen[0].session == "abc" and seen[0].meta == {"k": "v"} and seen[0].args == {"a": 1}


def test_principal_resolver_failures_deny(caplog: pytest.LogCaptureFixture) -> None:
    def boom(_: Any) -> Any:
        raise LookupError("db down")

    async def coro() -> list[str]:
        return ["admin"]

    for resolver in (boom, lambda _: 42, lambda _: coro()):
        j = jigi(principal=resolver)
        with caplog.at_level(logging.ERROR, logger="tooljigi"), j.context("x"):
            assert j.check("get_user").reason == "principal_error"
            assert j.current_principal() is None
    assert "principal resolver failed" in caplog.text


async def test_acontext_with_async_and_sync_resolvers() -> None:
    async def resolve(user: Any) -> list[str]:
        await asyncio.sleep(0)
        return list(user)

    j = jigi(principal=resolve)
    with pytest.raises(TypeError, match="acontext"), j.context(["admin"]):
        pass  # pragma: no cover
    async with j.acontext(["admin"]):
        assert j.check("delete_user").allowed
    plain = jigi()
    async with plain.acontext("viewer"):
        assert plain.check("get_user").allowed

    async def fail(_: Any) -> Any:
        raise RuntimeError

    failing = jigi(principal=fail)
    async with failing.acontext("x"):
        assert failing.check("get_user").reason == "principal_error"


async def test_tasks_and_threads_are_isolated() -> None:
    j = jigi()
    results: dict[str, bool] = {}

    async def worker(role: str) -> None:
        async with j.acontext(role):
            await asyncio.sleep(0.005)
            results[role] = j.is_allowed("delete_user")

    await asyncio.gather(*(worker(r) for r in ["viewer", "admin"] * 20))
    assert results == {"viewer": False, "admin": True}

    errors: list[str] = []
    barrier = threading.Barrier(10)

    def thread(role: str) -> None:
        with j.context(role):
            barrier.wait()
            if j.is_allowed("delete_user") is not (role == "admin"):
                errors.append(role)

    threads = [threading.Thread(target=thread, args=(r,)) for r in ["viewer", "admin"] * 5]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


# ---------------------------------------------------------------------- check


def test_check_input_validation() -> None:
    j = jigi()
    assert j.check("bad name", principal="admin").reason == "invalid_tool"
    assert j.check(None, principal="admin").tool == "<invalid>"
    assert j.check("get_user", ["x"], principal="admin").reason == "invalid_args"  # type: ignore[arg-type]
    assert j.check("get_user", principal={"roles": ["admin"]}).allowed
    assert j.is_allowed("get_user", principal="viewer")


def test_list_phase_and_filter() -> None:
    ask = gate("ask", lambda ctx: {"verdict": "ask"} if ctx.tool == "delete_user" else None)
    j = Jigi([roles_gate(RBAC), ask])

    def get_user() -> None: ...

    class Named:
        name = "query_db"

    tools: list[Any] = ["delete_user", get_user, Named(), object(), "nope"]
    with j.context("admin"):
        kept = j.filter(tools)
    assert kept == tools[:3]  # ask stays visible; unnamed and unknown are dropped
    assert j.filter([{"n": "get_user"}], name=lambda t: t["n"], principal="viewer") == [{"n": "get_user"}]


def test_modify_is_allow_while_listing() -> None:
    j = Jigi([gate("m", {"verdict": "modify", "args": {"x": 1}})], allow_anonymous=True)
    assert j.check("t", phase="list").verdict is Verdict.ALLOW


# ------------------------------------------------------------------ execution


def test_execute_runs_records_and_emits() -> None:
    events: list[Event] = []
    recorded: list[tuple[CallContext, Outcome]] = []
    cap = FunctionGate(
        "cap",
        lambda ctx: {"verdict": "modify", "args": {**(ctx.args or {}), "limit": 5}},
        record=lambda ctx, outcome: recorded.append((ctx, outcome)),
    )
    j = Jigi([roles_gate(RBAC), cap], sinks=[events.append])
    with j.context("admin"):
        out = j.execute("query_db", {"limit": 50}, lambda args: dict(args))
    assert out == {"limit": 5}
    ctx, outcome = recorded[0]
    assert ctx.args == {"limit": 5} and outcome.ok and outcome.result == {"limit": 5}
    assert [e.kind for e in events] == ["decision", "result"]
    assert events[0].decision.verdict is Verdict.MODIFY


def test_execute_failure_and_denial() -> None:
    recorded: list[Outcome] = []
    j = Jigi([roles_gate(RBAC), FunctionGate("rec", lambda c: None, record=lambda c, o: recorded.append(o))])

    def boom(_: Mapping[str, Any]) -> None:
        raise KeyError("x")

    with j.context("admin"):
        with pytest.raises(KeyError):
            j.execute("get_user", None, boom)
        with pytest.raises(ToolDenied) as info:
            j.execute("nope", {}, lambda a: None)
    assert recorded[0].ok is False and recorded[0].error == "KeyError"
    assert info.value.decision.reason == "no_rule" and "denied by rbac" in str(info.value)
    assert len(recorded) == 1


def test_record_and_sink_failures_are_contained(caplog: pytest.LogCaptureFixture) -> None:
    def bad_sink(event: Event) -> None:
        raise RuntimeError("sink down")

    def bad_record(ctx: CallContext, outcome: Outcome) -> None:
        raise RuntimeError("store down")

    j = Jigi(
        [FunctionGate("g", lambda c: {"verdict": "allow"}, record=bad_record)], sinks=[bad_sink], allow_anonymous=True
    )
    with caplog.at_level(logging.ERROR, logger="tooljigi"):
        assert j.execute("t", {}, lambda a: "ok") == "ok"
    assert "sink raised" in caplog.text and "failed to record" in caplog.text


async def test_aexecute() -> None:
    recorded: list[Outcome] = []
    j = Jigi(
        [FunctionGate("g", lambda c: {"verdict": "allow"}, record=lambda c, o: recorded.append(o))],
        allow_anonymous=True,
    )

    async def ok(args: Mapping[str, Any]) -> str:
        return "done"

    async def fail(args: Mapping[str, Any]) -> str:
        raise ValueError

    assert await j.aexecute("t", {"a": 1}, ok) == "done"
    with pytest.raises(ValueError):
        await j.aexecute("t", {}, fail)
    with pytest.raises(ToolDenied):
        await j.aexecute("bad name", {}, ok)
    assert [o.ok for o in recorded] == [True, False]


# ------------------------------------------------------------------- approval

ASK = gate("approve", {"verdict": "ask", "reason": "risky"})
ALLOW = gate("allow", {"verdict": "allow"})


def test_ask_without_approver_is_denied() -> None:
    j = Jigi([ALLOW, ASK], allow_anonymous=True)
    with pytest.raises(ToolDenied) as info:
        j.execute("t", {}, lambda a: None)
    assert info.value.decision.reason == "approval_unavailable"
    assert not j.check("t").allowed and j.check("t").verdict is Verdict.ASK


@pytest.mark.parametrize(("answer", "ok"), [(True, True), (False, False), ("yes", False), (1, False)])
def test_sync_approver_answers(answer: object, ok: bool) -> None:
    seen: list[Decision] = []
    j = Jigi([ALLOW, ASK], approver=lambda ctx, d: seen.append(d) or answer, allow_anonymous=True)
    if ok:
        assert j.execute("t", {}, lambda a: "ran") == "ran"
    else:
        with pytest.raises(ToolDenied) as info:
            j.execute("t", {}, lambda a: "ran")
        assert info.value.decision.reason == "approval_denied"
    assert seen[0].reason == "risky"


def test_approval_keeps_modified_args() -> None:
    j = Jigi(
        [gate("m", {"verdict": "modify", "args": {"x": 2}}), ASK], approver=lambda c, d: True, allow_anonymous=True
    )
    assert j.execute("t", {"x": 1}, lambda a: dict(a)) == {"x": 2}


def test_approver_errors_deny(caplog: pytest.LogCaptureFixture) -> None:
    def boom(ctx: CallContext, d: Decision) -> bool:
        raise RuntimeError

    async def async_answer(ctx: CallContext, d: Decision) -> bool:
        return True

    for approver, reason in ((boom, "approval_error"), (async_answer, "approval_needs_async")):
        j = Jigi([ALLOW, ASK], approver=approver, allow_anonymous=True)
        with caplog.at_level(logging.ERROR, logger="tooljigi"), pytest.raises(ToolDenied) as info:
            j.execute("t", {}, lambda a: None)
        assert info.value.decision.reason == reason
    assert "make the tool async" in caplog.text


async def test_async_approver() -> None:
    async def approve(ctx: CallContext, d: Decision) -> bool:
        return ctx.principal is not None and ctx.principal.id == "boss"

    j = Jigi([ALLOW, ASK], approver=approve)

    async def run(args: Mapping[str, Any]) -> str:
        return "ran"

    async with j.acontext({"id": "boss"}):
        assert await j.aexecute("t", {}, run) == "ran"
    async with j.acontext({"id": "intern"}):
        with pytest.raises(ToolDenied):
            await j.aexecute("t", {}, run)
    sync_ok = Jigi([ALLOW, ASK], approver=lambda c, d: True, allow_anonymous=True)
    assert await sync_ok.aexecute("t", {}, run) == "ran"

    def boom(ctx: CallContext, d: Decision) -> bool:
        raise RuntimeError

    broken = Jigi([ALLOW, ASK], approver=boom, allow_anonymous=True)
    with pytest.raises(ToolDenied) as info:
        await broken.aexecute("t", {}, run)
    assert info.value.decision.reason == "approval_error"
    with pytest.raises(ToolDenied) as info:
        await Jigi([ALLOW, ASK], allow_anonymous=True).aexecute("t", {}, run)
    assert info.value.decision.reason == "approval_unavailable"


# -------------------------------------------------------------------- protect


def test_protect_forms_and_arguments() -> None:
    seen: list[Mapping[str, Any] | None] = []
    j = Jigi([gate("probe", lambda ctx: seen.append(ctx.args) or {"verdict": "allow"})], allow_anonymous=True)

    @j.protect
    def query_db(sql: str, limit: int = 10, **extra: Any) -> tuple[str, int, dict[str, Any]]:
        """Run SQL."""
        return sql, limit, extra

    @j.protect("export_csv")
    def export(path: str) -> str:
        return path

    class Service:
        @j.protect()
        def get_user(self, uid: str) -> str:
            return uid

    assert query_db.__name__ == "query_db" and query_db.__doc__ == "Run SQL."
    assert query_db.__tooljigi_name__ == "query_db"  # type: ignore[attr-defined]
    assert query_db("select 1", trace=True) == ("select 1", 10, {"trace": True})
    assert export("/tmp/x") == "/tmp/x"
    assert Service().get_user("u1") == "u1"
    assert seen == [{"sql": "select 1", "limit": 10, "trace": True}, {"path": "/tmp/x"}, {"uid": "u1"}]


def test_protect_applies_modified_arguments() -> None:
    def cap(ctx: CallContext) -> Any:
        return {"verdict": "modify", "args": {**(ctx.args or {}), "limit": 5, "audit": True, "unknown": 1}}

    j = Jigi([gate("cap", cap)], allow_anonymous=True)

    @j.protect
    def query_db(sql: str, limit: int = 10, **extra: Any) -> tuple[int, dict[str, Any]]:
        return limit, extra

    @j.protect
    def strict(limit: int) -> int:
        return limit

    assert query_db("q", limit=100) == (5, {"audit": True, "unknown": 1})
    assert strict(9) == 5  # names the function does not take are ignored


def test_protect_denies_without_running_body() -> None:
    ran: list[str] = []
    j = jigi()

    @j.protect
    def delete_user(uid: str) -> str:
        ran.append(uid)
        return "deleted"

    @j.protect(on_deny="message")
    def query_db() -> str:
        ran.append("q")
        return "rows"

    with j.context("viewer"):
        with pytest.raises(ToolDenied):
            delete_user("u1")
        assert query_db() == DEFAULT_DENY_MESSAGE
    assert ran == []


async def test_protect_async() -> None:
    j = jigi(on_deny="message", deny_message="nope")

    @j.protect
    async def delete_user(uid: str) -> str:
        return f"deleted {uid}"

    @j.protect(on_deny="raise")
    async def query_db() -> str:
        return "rows"

    async with j.acontext("admin"):
        assert await delete_user("u1") == "deleted u1"
    async with j.acontext("viewer"):
        assert await delete_user("u2") == "nope"
        with pytest.raises(ToolDenied):
            await query_db()
    assert j.deny_message == "nope"


def test_protect_rejects_bad_names() -> None:
    j = jigi()
    with pytest.raises(ValueError, match="invalid tool name"):
        j.protect("bad name")(lambda: None)
    with pytest.raises(ValueError, match="invalid tool name"):
        j.protect(lambda: None)
    with pytest.raises(ValueError, match="on_deny"):
        j.protect("x", on_deny="ignore")(lambda: None)  # type: ignore[arg-type]


def test_tool_rbac_through_rbac_gate() -> None:
    tool_rbac = pytest.importorskip("tool_rbac", minversion="1.1")
    policy = {"version": 1, "roles": {"viewer": {"allow": ["get_*"]}, "admin": {"allow": ["*"], "deny": ["drop_db"]}}}
    j = Jigi([tool_rbac.RBACGate.from_config(policy)])
    with j.context("viewer"):
        assert j.check("get_user").allowed
        assert j.check("query_db").reason.startswith("no_rule")
    with j.context("admin"):
        assert j.check("drop_db").reason.startswith("denied_by_rule")
    guard = tool_rbac.ToolGuard.from_dict(policy, resolve_roles=lambda r: r)
    bare = FunctionGate("rbac", lambda ctx: guard.check(ctx.tool, roles=["admin"]))
    assert (
        Jigi([bare], allow_anonymous=True).check("get_user").reason == "invalid_decision"
    )  # a bare tool_rbac.Decision is refused


class _NonCoroutineAwaitable:
    def __await__(self) -> Any:
        yield
        return True


def test_mapping_config_and_non_coroutine_awaitables() -> None:
    j = Jigi([ALLOW, ASK], config={"version": 1}, approver=lambda c, d: _NonCoroutineAwaitable(), allow_anonymous=True)
    with pytest.raises(ToolDenied) as info:
        j.execute("t", {}, lambda a: None)
    assert info.value.decision.reason == "approval_needs_async"
    k = Jigi([ALLOW], principal=lambda _: _NonCoroutineAwaitable())
    with k.context("x"):
        assert k.check("t").reason == "principal_error"


def test_gates_without_record_are_skipped() -> None:
    recorded: list[Outcome] = []

    class NoRecord:
        def check(self, ctx: CallContext) -> Any:
            return {"verdict": "allow"}

    j = Jigi(
        [NoRecord(), FunctionGate("r", lambda c: None, record=lambda c, o: recorded.append(o))], allow_anonymous=True
    )
    assert j.execute("t", {}, lambda a: 1) == 1
    assert len(recorded) == 1


# ------------------------------------------------------- hooks for other gates


def test_list_phase_meta_carries_the_tool_object() -> None:
    seen: list[object] = []

    def look(ctx: CallContext) -> Any:
        seen.append(ctx.meta.get("tool"))
        return {"verdict": "allow"}

    tool = {"name": "get_user", "description": "d"}
    assert Jigi([FunctionGate("look", look)]).filter([tool], name=lambda t: t["name"], principal="x") == [tool]
    assert seen == [tool]


class ApprovingGate:
    name = "approving"

    def __init__(self, answer: bool) -> None:
        self.answer = answer
        self.asked: list[str] = []

    def check(self, ctx: CallContext) -> Any:
        return {"verdict": "ask", "reason": "needs_approval"}

    def approve(self, ctx: CallContext, decision: Decision) -> bool:
        self.asked.append(ctx.tool)
        return self.answer


@pytest.mark.parametrize(("answer", "ok"), [(True, True), (False, False)])
def test_gate_with_approve_is_the_default_approver(answer: bool, ok: bool) -> None:
    g = ApprovingGate(answer)
    j = Jigi([ALLOW, g])
    with j.context("viewer"):
        if ok:
            assert j.execute("get_user", {}, lambda a: "ran") == "ran"
        else:
            with pytest.raises(ToolDenied):
                j.execute("get_user", {}, lambda a: "ran")
    assert g.asked == ["get_user"]


def test_explicit_approver_wins_over_gate() -> None:
    g = ApprovingGate(False)
    j = Jigi([ALLOW, g], approver=lambda c, d: True)
    with j.context("viewer"):
        assert j.execute("get_user", {}, lambda a: "ran") == "ran"
    assert g.asked == []


def test_two_approving_gates_are_ambiguous() -> None:
    with pytest.raises(ConfigError, match="more than one gate can approve"):
        Jigi([ApprovingGate(True), ApprovingGate(False)])


def test_filter_reads_names_from_dicts() -> None:
    j = Jigi([FunctionGate("all", lambda ctx: {"verdict": "allow"} if ctx.tool != "drop" else None)])
    tools = [{"name": "get_user"}, {"type": "function", "function": {"name": "search"}}, {"name": "drop"}, {}]
    assert j.filter(tools, principal="x") == tools[:2]
