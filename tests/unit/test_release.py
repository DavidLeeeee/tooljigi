"""Regression tests for the 1.0.0 pre-release reviews (S2-S5, S8-S11 of the consolidated fix list)."""

from __future__ import annotations

import asyncio
import logging
from collections import Counter, OrderedDict, UserDict, defaultdict, namedtuple
from pathlib import Path
from typing import Any

import pytest

from tooljigi import ConfigError, Decision, Event, FunctionGate, Jigi, KillSwitch, ToolDenied, Verdict, _family
from tooljigi.model import FrozenDict, FrozenList, FrozenSet, thaw

ALLOW = FunctionGate("allow", lambda c: {"verdict": "allow"})
ASK = FunctionGate("ask", lambda c: {"verdict": "ask", "reason": "check"} if c.phase == "call" else None)
USER = {"id": "u1", "roles": ["admin"]}


# ------------------------------------------------ S3: no known caller is denied by default


def test_outside_a_context_nothing_runs() -> None:
    ran: list[int] = []
    jigi = Jigi.from_dict({"version": 1, "jigi": {"allow": ["*"]}})
    with pytest.raises(ToolDenied) as info:
        jigi.execute("t", {}, lambda a: ran.append(1))
    assert info.value.decision.reason == "no_context" and info.value.decision.gate == "tooljigi"
    assert ran == []
    assert jigi.filter(["t"]) == []


def test_a_resolver_returning_none_is_denied() -> None:
    jigi = Jigi([ALLOW], principal=lambda token: None)
    with jigi.context("no token"):
        assert jigi.check("t").reason == "no_principal"
        assert jigi.filter(["t"]) == []
    assert jigi.check("t", principal=None).reason == "no_principal"
    assert jigi.check("t", principal=USER).allowed


def test_a_lost_context_in_a_thread_is_denied() -> None:
    import threading

    jigi = Jigi([ALLOW])
    seen: list[str] = []
    with jigi.context(USER):
        assert jigi.check("t").allowed
        thread = threading.Thread(target=lambda: seen.append(jigi.check("t").reason))
        thread.start()
        thread.join()
    assert seen == ["no_context"]


async def test_async_paths_deny_without_a_caller() -> None:
    jigi = Jigi([ALLOW])

    async def call(args: Any) -> str:
        return "ran"

    with pytest.raises(ToolDenied) as info:
        await jigi.aexecute("t", {}, call)
    assert info.value.decision.reason == "no_context"
    async with jigi.acontext(None):
        assert await jigi.aexecute("t", {}, call, denied=lambda d: d.reason) == "no_principal"


def test_allow_anonymous_lets_gates_decide() -> None:
    seen: list[object] = []
    jigi = Jigi(
        [FunctionGate("look", lambda c: seen.append(c.principal) or {"verdict": "allow"})], allow_anonymous=True
    )
    assert jigi.execute("t", {}, lambda a: "ran") == "ran"
    with jigi.context(None):
        assert jigi.check("t").allowed
    assert seen == [None, None]


def test_a_failed_resolver_is_still_a_principal_error_with_anonymous_allowed() -> None:
    def boom(_: object) -> object:
        raise RuntimeError("token sk-123")

    jigi = Jigi([ALLOW], principal=boom, allow_anonymous=True)
    with jigi.context("x"):
        assert jigi.check("t").reason == "principal_error"


# ------------------------------------------------ S2: approval waits do not freeze the decision


def _stop_file_approver(stop: Path) -> Any:
    def approver(ctx: Any, decision: Decision) -> bool:
        stop.write_text("")
        return True

    return approver


def test_kill_switch_turned_on_during_approval_stops_the_call(tmp_path: Path) -> None:
    stop = tmp_path / "STOP"
    ran: list[int] = []
    jigi = Jigi.from_dict(
        {"version": 1, "jigi": {"kill_switch_file": str(stop)}},
        gates=[ALLOW, ASK],
        approver=_stop_file_approver(stop),
    )
    with jigi.context(USER), pytest.raises(ToolDenied) as info:
        jigi.execute("t", {}, lambda a: ran.append(1))
    assert info.value.decision.reason == "kill_switch"
    assert ran == []


async def test_kill_switch_during_async_approval(tmp_path: Path) -> None:
    stop = tmp_path / "STOP"

    async def approver(ctx: Any, decision: Decision) -> bool:
        await asyncio.sleep(0)
        stop.write_text("")
        return True

    jigi = Jigi([KillSwitch(file=stop), ALLOW, ASK], approver=approver)
    ran: list[int] = []

    async def call(args: Any) -> None:
        ran.append(1)

    async with jigi.acontext(USER):
        reason = await jigi.aexecute("t", {}, call, denied=lambda d: d.reason)
    assert reason == "kill_switch" and ran == []


def test_kill_switch_reads_again_at_admit(tmp_path: Path) -> None:
    stop = tmp_path / "STOP"
    switch = KillSwitch(file=stop)
    from tooljigi import CallContext

    ctx = CallContext("t", {}, None)
    assert switch.admit(ctx) is None
    stop.write_text("t\n")
    decision = switch.admit(ctx)
    assert decision is not None and decision.reason == "kill_switch"


def test_a_revoked_permission_during_approval_denies() -> None:
    revoked: list[bool] = []

    def rbac(ctx: Any) -> dict[str, str]:
        return {"verdict": "deny", "reason": "no_rule"} if revoked else {"verdict": "allow"}

    def approver(ctx: Any, decision: Decision) -> bool:
        revoked.append(True)
        return True

    events: list[Event] = []
    jigi = Jigi([FunctionGate("rbac", rbac), ASK], approver=approver, sinks=[events.append])
    with jigi.context(USER):
        decision = jigi.execute("t", {}, lambda a: "ran", denied=lambda d: d)
    assert isinstance(decision, Decision) and decision.reason == "no_rule" and decision.gate == "rbac"
    assert [e.decision.reason for e in events][-1] == "no_rule"
    assert [t.verdict for t in decision.trail] == ["allow", "ask", "deny"]


def test_a_new_ask_during_approval_is_not_covered() -> None:
    late: list[bool] = []

    def second(ctx: Any) -> Any:
        return {"verdict": "ask", "reason": "late"} if late else None

    def approver(ctx: Any, decision: Decision) -> bool:
        late.append(True)
        return True

    jigi = Jigi([ALLOW, ASK, FunctionGate("second", second)], approver=approver)
    with jigi.context(USER):
        assert jigi.execute("t", {}, lambda a: "ran", denied=lambda d: d.reason) == "changed_during_approval"


def test_changed_arguments_during_approval_deny() -> None:
    value: list[int] = [1]

    def modify(ctx: Any) -> Any:
        return {"verdict": "modify", "args": {"n": value[0]}}

    def approver(ctx: Any, decision: Decision) -> bool:
        value[0] = 2
        return True

    jigi = Jigi([FunctionGate("m", modify), ASK], approver=approver)
    with jigi.context(USER):
        assert jigi.execute("t", {}, lambda a: a, denied=lambda d: d.reason) == "changed_during_approval"


def test_the_same_asks_again_after_approval_run() -> None:
    budget = [90]

    def nearly(ctx: Any) -> Any:
        return {"verdict": "ask", "reason": f"budget_nearly_used ({budget[0]}%)"}

    def approver(ctx: Any, decision: Decision) -> bool:
        budget[0] = 95  # another call used a little more meanwhile: same gate, still covered
        return True

    jigi = Jigi([ALLOW, FunctionGate("budget", nearly)], approver=approver)
    with jigi.context(USER):
        assert jigi.execute("t", {"a": 1}, lambda a: dict(a)) == {"a": 1}


def test_a_modified_call_still_runs_after_approval() -> None:
    jigi = Jigi([FunctionGate("m", lambda c: {"verdict": "modify", "args": {"n": 1}}), ASK], approver=lambda c, d: True)
    with jigi.context(USER):
        assert jigi.execute("t", {"n": 5}, lambda a: dict(a)) == {"n": 1}


# --------------------------------------------- S4: a parameter named self/cls is still checked


def test_plain_function_first_parameter_named_cls_reaches_gates() -> None:
    seen: list[dict[str, Any]] = []
    jigi = Jigi([FunctionGate("g", lambda c: seen.append(dict(c.args or {})) or {"verdict": "allow"})])

    @jigi.protect
    def set_class(cls: str, user: str) -> str:
        return cls

    @jigi.protect
    def set_self(self: str) -> str:
        return self

    with jigi.context(USER):
        assert set_class("admin", "u") == "admin"
        assert set_self("me") == "me"
    assert seen == [{"cls": "admin", "user": "u"}, {"self": "me"}]


def test_a_gate_can_deny_on_cls() -> None:
    jigi = Jigi(
        [FunctionGate("g", lambda c: {"verdict": "deny"} if c.args["cls"] == "admin" else {"verdict": "allow"})]
    )
    ran: list[str] = []

    @jigi.protect
    def set_class(cls: str) -> None:
        ran.append(cls)

    with jigi.context(USER):
        with pytest.raises(ToolDenied):
            set_class("admin")
        set_class("user")
    assert ran == ["user"]


def test_receivers_of_real_methods_are_left_out() -> None:
    seen: list[dict[str, Any]] = []
    jigi = Jigi([FunctionGate("g", lambda c: seen.append(dict(c.args or {})) or {"verdict": "allow"})])

    class Service:
        @jigi.protect
        def run(self, n: int) -> int:
            return n

        @classmethod
        @jigi.protect
        def build(cls, n: int) -> int:
            return n

    class Child(Service):
        pass

    with jigi.context(USER):
        assert Service().run(1) == 1 and Child().run(2) == 2
        assert Service.build(3) == 3 and Child.build(4) == 4
        assert Service.run(Service(), n=5) == 5
    assert seen == [{"n": 1}, {"n": 2}, {"n": 3}, {"n": 4}, {"n": 5}]


def test_a_static_method_with_a_self_parameter_is_checked() -> None:
    seen: list[dict[str, Any]] = []
    jigi = Jigi([FunctionGate("g", lambda c: seen.append(dict(c.args or {})) or {"verdict": "allow"})])

    class Box:
        @staticmethod
        @jigi.protect
        def put(self: str) -> str:
            return self

    with jigi.context(USER):
        assert Box.put("x") == "x"
    assert seen == [{"self": "x"}]


def test_a_keyword_only_self_is_an_argument() -> None:
    seen: list[dict[str, Any]] = []
    jigi = Jigi([FunctionGate("g", lambda c: seen.append(dict(c.args or {})) or {"verdict": "allow"})])

    @jigi.protect
    def odd(*, self: int = 1) -> int:
        return self

    with jigi.context(USER):
        assert odd(self=2) == 2
        assert odd() == 1
    assert seen == [{"self": 2}, {"self": 1}]


# ----------------------------------------------- S5: every mapping, list and set is frozen


Point = namedtuple("Point", "x y")


class MyList(list[Any]):
    pass


class MySet(set[Any]):
    pass


@pytest.mark.parametrize(
    "value",
    [
        OrderedDict(path="/tmp/ok"),
        defaultdict(int, path="/tmp/ok"),
        Counter(path=1),
        UserDict(path="/tmp/ok"),
    ],
)
def test_nested_mappings_of_any_kind_are_frozen(value: Any) -> None:
    changed: list[bool] = []

    def mutate(ctx: Any) -> Any:
        try:
            ctx.args["o"]["path"] = "/etc/passwd"
            changed.append(True)
        except TypeError:
            changed.append(False)
        return {"verdict": "allow"}

    jigi = Jigi([FunctionGate("m", mutate)])
    with jigi.context(USER):
        got = jigi.execute("t", {"o": value}, lambda a: a["o"])
    assert changed == [False]
    assert type(got) is dict and got == dict(value)
    assert got is not value


def test_list_and_set_subclasses_are_frozen_and_copied() -> None:
    seen: dict[str, Any] = {}
    jigi = Jigi([FunctionGate("g", lambda c: seen.update(c.args) or {"verdict": "allow"})])
    items, members = MyList([1, [2]]), MySet({3})
    with jigi.context(USER):
        got = jigi.execute("t", {"l": items, "s": members, "p": Point([1], 2)}, lambda a: a)
    assert isinstance(seen["l"], FrozenList) and isinstance(seen["l"][1], FrozenList)
    assert isinstance(seen["s"], FrozenSet)
    assert isinstance(seen["p"], Point) and isinstance(seen["p"].x, FrozenList)
    assert type(got["l"]) is list and got["l"] == [1, [2]] and got["l"] is not items
    assert type(got["s"]) is set and got["s"] == {3}
    assert type(got["p"]) is Point and type(got["p"].x) is list


def test_a_change_to_a_subclass_after_the_check_does_not_reach_the_tool() -> None:
    value = OrderedDict(path="/tmp/ok")

    def change_after_check(ctx: Any) -> Any:
        value["path"] = "/etc/shadow"  # another thread, between the check and the call
        return {"verdict": "allow"}

    jigi = Jigi([FunctionGate("g", change_after_check)])
    with jigi.context(USER):
        assert jigi.execute("t", {"o": value}, lambda a: a["o"]["path"]) == "/tmp/ok"


def test_thaw_returns_plain_containers() -> None:
    frozen = FrozenDict({"a": FrozenList([FrozenSet({1})])})
    assert thaw(frozen) == {"a": [{1}]} and type(thaw(frozen)["a"]) is list
    assert thaw(OrderedDict(a=1)) == {"a": 1} and type(thaw(OrderedDict(a=1))) is dict
    assert thaw((1, [2])) == (1, [2])


# ---------------------------------------- S8: a Decision with a string verdict is understood


def test_decision_accepts_a_verdict_string() -> None:
    assert Decision("deny", "t", "r", "g").verdict is Verdict.DENY  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Decision("maybe", "t", "r", "g")  # type: ignore[arg-type]


def test_a_gate_returning_a_decision_with_a_string_verdict() -> None:
    events: list[Event] = []
    deny = FunctionGate("g", lambda c: Decision("deny", c.tool, "nope", "g"))  # type: ignore[arg-type]
    jigi = Jigi([ALLOW, deny], sinks=[events.append])
    with jigi.context(USER):
        decision = jigi.check("t")
    assert decision.verdict is Verdict.DENY and decision.reason == "nope" and events


def test_a_decision_with_a_broken_verdict_is_invalid() -> None:
    broken = Decision(Verdict.ALLOW, "t", "r", "g")
    object.__setattr__(broken, "verdict", "maybe")
    jigi = Jigi([FunctionGate("g", lambda c: broken)])
    with jigi.context(USER):
        decision = jigi.check("t")
    assert decision.reason == "invalid_decision"


def test_a_gate_building_a_bad_decision_is_a_gate_error() -> None:
    jigi = Jigi([FunctionGate("g", lambda c: Decision("maybe", c.tool, "x", "g"))])  # type: ignore[arg-type]
    with jigi.context(USER):
        assert jigi.check("t").reason == "gate_error"


# --------------------------------------------------- S9: generators cannot be protected


def test_generator_functions_are_refused() -> None:
    jigi = Jigi([ALLOW])

    def gen() -> Any:
        yield 1

    async def agen() -> Any:
        yield 1

    with pytest.raises(TypeError, match="generator"):
        jigi.protect(gen)
    with pytest.raises(TypeError, match="generator"):
        jigi.protect("agen")(agen)


# -------------------------------------------------------- S10: old family gates are refused


class _OldGate:
    name = "old"

    def check(self, ctx: Any) -> None:
        return None


def test_old_family_gates_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_OldGate, "__module__", "tool_budget.budget")
    monkeypatch.setattr(_family, "_installed", lambda name: "0.2.0" if name == "tool-budget" else None)
    with pytest.raises(ConfigError, match=r"tool-budget 0\.2\.0"):
        Jigi([_OldGate()])
    with pytest.raises(ConfigError, match="allow_old_gates"):
        Jigi([ALLOW], sinks=[_OldGate()])  # sinks too
    assert Jigi([_OldGate()], allow_old_gates=True).gates == ("old",)


@pytest.mark.parametrize(
    ("version", "minimum", "old"),
    [
        ("0.2.0", (1, 0, 0), True),
        ("1.0.0rc1", (1, 0, 0), True),
        ("1.0.0.dev3", (1, 0, 0), True),
        ("1.0.0", (1, 0, 0), False),
        ("1.0", (1, 0, 0), False),
        ("1.0.0.post1", (1, 0, 0), False),
        ("1.0.1a1", (1, 0, 0), False),
        ("1.1.1", (1, 1, 2), True),
        ("1.1.2", (1, 1, 2), False),
        ("2.0.0", (1, 1, 2), False),
        ("garbage", (1, 0, 0), True),
    ],
)
def test_version_comparison(version: str, minimum: tuple[int, ...], old: bool) -> None:
    assert _family._too_old(version, minimum) is old


def test_family_gates_not_installed_as_distributions_are_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_OldGate, "__module__", "tool_args")
    monkeypatch.setattr(_family, "_installed", lambda name: None)
    assert Jigi([_OldGate()]).gates == ("old",)


def test_installed_family_releases_pass() -> None:
    assert _family._installed("no-such-distribution-tooljigi") is None
    _family.check_family([ALLOW])


# ---------------------------------------------- S11: failures are logged without their text


def test_gate_exception_text_stays_out_of_error_logs(caplog: pytest.LogCaptureFixture) -> None:
    def leaky(ctx: Any) -> Any:
        raise RuntimeError(f"bad token {ctx.args['token']}")

    def bad_sink(event: Event) -> None:
        raise RuntimeError("sink sk-live-SECRET")

    jigi = Jigi([FunctionGate("leaky", leaky)], sinks=[bad_sink])
    with caplog.at_level(logging.ERROR, logger="tooljigi"), jigi.context(USER):
        assert jigi.check("t", {"token": "sk-live-SECRET"}).reason == "gate_error"
    text = "\n".join(r.getMessage() for r in caplog.records) + "".join(str(r.exc_info) for r in caplog.records)
    assert "SECRET" not in text and "RuntimeError" in text

    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="tooljigi"), jigi.context(USER):
        jigi.check("t", {"token": "sk-live-SECRET"})
    assert any(r.levelno == logging.DEBUG and r.exc_info for r in caplog.records)
