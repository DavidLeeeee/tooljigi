"""Regression tests for the findings of the code review (C1, C2, H1-H5, M2-M9) and the admit hook."""

from __future__ import annotations

import json
import pickle
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from tooljigi import (
    DEFAULT_DENY_MESSAGE,
    AllowList,
    CallContext,
    Decision,
    Event,
    FunctionGate,
    Jigi,
    KillSwitch,
    Outcome,
    Principal,
    ToolDenied,
    Verdict,
)
from tooljigi.model import FrozenDict, FrozenList, FrozenSet, thaw

ALLOW = FunctionGate("allow", lambda c: {"verdict": "allow"})


def on_call(result: Any) -> Any:
    return lambda ctx: result if ctx.phase == "call" else None


# ------------------------------------------------- C1: long names reach gates unchanged


def test_long_valid_names_are_judged_by_their_real_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KS", "export_*")
    j = Jigi([KillSwitch(env="KS"), AllowList(allow=["*"], deny=["export_*"]), ALLOW])
    long = "export_" + "x" * 200
    with j.context("u"):
        decision = j.check(long)
    assert decision.verdict is Verdict.DENY and decision.tool == long and decision.reason == "kill_switch"
    monkeypatch.delenv("KS")
    with j.context("u"):
        assert j.check(long).reason == "deny: export_*"
        assert j.check("server__namespace__" + "a" * 230).allowed  # 249 chars


def test_invalid_names_are_still_denied_and_shown_safely() -> None:
    j = Jigi([ALLOW])
    assert j.check("bad name").tool == "bad name"
    assert j.check("x" * 257).tool == "<invalid>"
    assert j.check("x" * 257).reason == "invalid_tool"
    assert j.check("\x00").tool == "<invalid>"


# ----------------------------------------------- C2: the approver sees the final arguments


def test_approver_sees_the_arguments_that_run() -> None:
    seen: list[dict[str, Any]] = []

    def approver(ctx: CallContext, decision: Decision) -> bool:
        seen.append(dict(ctx.args or {}))
        return True

    raise_amount = FunctionGate("m", on_call({"verdict": "modify", "args": {"amount": 1_000_000}}))
    ask = FunctionGate("a", on_call({"verdict": "ask"}))
    j = Jigi([ALLOW, raise_amount, ask], approver=approver, allow_anonymous=True)
    ran = j.execute("pay", {"amount": 10}, lambda a: dict(a))
    assert seen == [{"amount": 1_000_000}] and ran == {"amount": 1_000_000}


async def test_async_approver_sees_the_arguments_that_run() -> None:
    seen: list[dict[str, Any]] = []

    async def approver(ctx: CallContext, decision: Decision) -> bool:
        seen.append(dict(ctx.args or {}))
        return True

    cap = FunctionGate("m", on_call({"verdict": "modify", "args": {"limit": 5}}))
    j = Jigi([ALLOW, cap, FunctionGate("a", on_call({"verdict": "ask"}))], approver=approver, allow_anonymous=True)

    async def run(args: Mapping[str, Any]) -> Any:
        return dict(args)

    assert await j.aexecute("search", {"limit": 50}, run) == {"limit": 5}
    assert seen == [{"limit": 5}]


# --------------------------------------------- H1: protect runs with exactly the final arguments


def strip(*names: str) -> FunctionGate:
    def check(ctx: CallContext) -> Any:
        if ctx.phase != "call" or not any(n in (ctx.args or {}) for n in names):
            return None
        return {"verdict": "modify", "args": {k: v for k, v in (ctx.args or {}).items() if k not in names}}

    return FunctionGate("strip", check)


def test_modify_can_remove_arguments() -> None:
    j = Jigi([ALLOW, strip("force", "extra")], allow_anonymous=True)

    @j.protect
    def rm(path: str, force: bool = False) -> tuple[str, bool]:
        return path, force

    @j.protect
    def rm_kwargs(path: str, **options: Any) -> tuple[str, dict[str, Any]]:
        return path, options

    @j.protect
    def needs(force: bool) -> bool:
        return force

    assert rm("/data", force=True) == ("/data", False)
    assert rm_kwargs("/data", force=True, keep=1) == ("/data", {"keep": 1})
    with pytest.raises(TypeError, match="required argument 'force'"):
        needs(True)


def test_modify_rebinds_methods_varargs_and_ignores_unknown_names() -> None:
    add = FunctionGate("add", on_call({"verdict": "modify", "args": {"a": 2, "rest": [7], "unknown": 1}}))
    j = Jigi([ALLOW, add], allow_anonymous=True)

    class Box:
        @j.protect
        def f(self, a: int, *rest: int) -> tuple[int, tuple[int, ...]]:
            return a, rest

    assert Box().f(1, 2, 3) == (2, (7,))


async def test_async_protect_removes_arguments() -> None:
    j = Jigi([ALLOW, strip("force")], allow_anonymous=True)

    @j.protect
    async def rm(path: str, force: bool = False) -> tuple[str, bool]:
        return path, force

    assert await rm("/x", force=True) == ("/x", False)


def test_the_body_gets_a_copy_not_the_callers_containers() -> None:
    j = Jigi([ALLOW], allow_anonymous=True)
    items: list[int] = []
    handle = object()

    @j.protect
    def append(target: list[int], other: object) -> object:
        target.append(1)
        return other

    assert append(items, handle) is handle  # objects that are not containers stay the same object
    assert items == []  # the body changed its own copy


def test_a_change_after_the_check_does_not_reach_the_body() -> None:
    """N3 (re-review): the body runs with what the gates saw, not with the caller's live dict."""
    shared = {"paths": ["ok.txt"]}

    def racing(ctx: CallContext) -> dict[str, str] | None:
        seen = list((ctx.args or {})["opts"]["paths"])
        shared["paths"][0] = "../../etc/shadow"  # another thread, right after the check
        return {"verdict": "allow"} if seen == ["ok.txt"] else {"verdict": "deny"}

    j = Jigi([FunctionGate("racing", racing)], allow_anonymous=True)

    @j.protect
    def read(opts: dict[str, list[str]]) -> list[str]:
        return opts["paths"]

    assert read(shared) == ["ok.txt"]


# ----------------------------------------------- H3: every gate sees the final arguments


def test_gates_before_a_modify_see_the_final_arguments() -> None:
    traversal = FunctionGate(
        "args",
        lambda c: {"verdict": "deny", "reason": "traversal"} if ".." in str((c.args or {}).get("path")) else None,
    )
    rewrite = FunctionGate("rewrite", on_call({"verdict": "modify", "args": {"path": "../../etc/shadow"}}))
    j = Jigi([ALLOW, traversal, rewrite], allow_anonymous=True)
    with pytest.raises(ToolDenied) as info:
        j.execute("read", {"path": "a"}, lambda a: dict(a))
    assert info.value.decision.reason == "traversal" and info.value.decision.gate == "args"


def test_a_gate_changing_the_arguments_again_is_denied() -> None:
    counter = iter(range(100))
    flaky = FunctionGate("flaky", on_call(None))
    flaky._check = lambda c: {"verdict": "modify", "args": {"n": next(counter)}} if c.phase == "call" else None  # type: ignore[attr-defined]
    j = Jigi([ALLOW, flaky], allow_anonymous=True)
    decision = j.check("t", {})
    assert (decision.verdict, decision.reason, decision.gate) == (Verdict.DENY, "modify_unstable", "flaky")
    assert [e.verdict for e in decision.trail] == ["allow", "modify", "allow", "error"]
    assert decision.trail[-1].reason == "modify_unstable"


def test_idempotent_modify_passes_the_recheck() -> None:
    cap = FunctionGate("cap", lambda c: {"verdict": "modify", "args": {"limit": 5}} if c.phase == "call" else None)
    j = Jigi([ALLOW, cap], allow_anonymous=True)
    decision = j.check("t", {"limit": 50})
    assert decision.verdict is Verdict.MODIFY and dict(decision.args or {}) == {"limit": 5}
    assert [e.gate for e in decision.trail] == ["allow", "cap", "allow", "cap"]


# ------------------------------------------------------------- H2: ask alone is not enough


def test_ask_alone_is_denied() -> None:
    j = Jigi([FunctionGate("budget", on_call({"verdict": "ask"}))], approver=lambda c, d: True)
    with j.context("nobody"), pytest.raises(ToolDenied) as info:
        j.execute("drop_database", {}, lambda a: "DROPPED")
    assert info.value.decision.reason == "no_gate_allowed"
    assert [(e.gate, e.verdict) for e in info.value.decision.trail] == [("budget", "ask")]


def test_ask_with_an_allow_still_asks() -> None:
    j = Jigi(
        [ALLOW, FunctionGate("budget", on_call({"verdict": "ask"}))], approver=lambda c, d: True, allow_anonymous=True
    )
    assert j.execute("t", {}, lambda a: "ran") == "ran"


def test_modify_counts_as_permission() -> None:
    cap = FunctionGate("cap", on_call({"verdict": "modify", "args": {"x": 1}}))
    assert Jigi([cap], allow_anonymous=True).execute("t", {}, lambda a: dict(a)) == {"x": 1}


# ------------------------------------------------------- H4: the kill switch adds both signals


@pytest.mark.parametrize(
    ("env", "file", "stopped"),
    [
        ("other_tool", "", True),  # empty file: everything, whatever the variable says
        ("other_tool", "send\n", True),
        ("send", None, True),
        ("other_tool", None, False),
        ("", "other\n", False),
        ("1", "other\n", True),
    ],
)
def test_kill_switch_env_and_file_both_count(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, env: str, file: str | None, stopped: bool
) -> None:
    stop = tmp_path / "STOP"
    if file is not None:
        stop.write_text(file)
    monkeypatch.setenv("KS", env)
    j = Jigi([ALLOW, KillSwitch(file=stop, env="KS")], allow_anonymous=True)
    assert (j.check("send").reason == "kill_switch") is stopped


# ---------------------------------------------- H5: only this call's refusal becomes the message


def test_message_mode_does_not_hide_a_body_that_ran() -> None:
    j = Jigi(
        [ALLOW, FunctionGate("no_inner", lambda c: {"verdict": "deny"} if c.tool == "inner" else None)],
        allow_anonymous=True,
    )
    effects: list[str] = []

    @j.protect
    def inner() -> str:
        return "x"

    @j.protect(on_deny="message")
    def outer() -> str:
        effects.append("wrote to DB")
        return inner()

    @j.protect(on_deny="message")
    def inner_message() -> str:
        return "unused"

    with pytest.raises(ToolDenied) as info:
        outer()
    assert info.value.decision.tool == "inner" and effects == ["wrote to DB"]
    deny_all = Jigi([FunctionGate("no", lambda c: {"verdict": "deny"})], on_deny="message")

    def tool() -> int:
        return 1

    assert deny_all.protect(tool)() == DEFAULT_DENY_MESSAGE


async def test_async_message_mode_does_not_hide_a_body_that_ran() -> None:
    j = Jigi(
        [ALLOW, FunctionGate("no_inner", lambda c: {"verdict": "deny"} if c.tool == "inner" else None)],
        allow_anonymous=True,
    )

    @j.protect
    async def inner() -> str:
        return "x"

    @j.protect(on_deny="message")
    async def outer() -> str:
        return await inner()

    with pytest.raises(ToolDenied):
        await outer()


def test_execute_denied_callback() -> None:
    j = Jigi([FunctionGate("no", lambda c: {"verdict": "deny", "reason": "nope"})], allow_anonymous=True)
    assert j.execute("t", {}, lambda a: 1, denied=lambda d: d.reason) == "nope"


# -------------------------------------------------- M3: None means "no caller"


def test_principal_none_is_no_caller() -> None:
    seen: list[object] = []
    j = Jigi([FunctionGate("look", lambda c: seen.append(c.principal) or {"verdict": "allow"})], allow_anonymous=True)
    j.check("t", principal=None)
    with j.context(None):
        j.check("t")
    j.check("t", principal="viewer")
    assert seen[:2] == [None, None] and seen[2] == Principal(roles=("viewer",))


def test_unusable_principal_in_check_is_a_principal_error() -> None:
    assert Jigi([ALLOW]).check("t", principal=42).reason == "principal_error"
    assert Jigi([ALLOW]).check("t", principal={"bad_key": 1}).reason == "principal_error"


# ---------------------------------------------------- M4: results reach sinks only on request


def test_results_reach_only_sinks_that_ask_for_them() -> None:
    plain: list[Event] = []

    class Auditor:
        receives_results = True

        def __init__(self) -> None:
            self.events: list[Event] = []

        def emit(self, event: Event) -> None:
            self.events.append(event)

    auditor = Auditor()
    recorded: list[Outcome] = []
    j = Jigi(
        [FunctionGate("allow", lambda c: {"verdict": "allow"}, record=lambda c, o: recorded.append(o))],
        sinks=[plain.append, auditor],
        allow_anonymous=True,
    )
    j.execute("t", {}, lambda a: "secret")
    plain_result = next(e for e in plain if e.kind == "result")
    audit_result = next(e for e in auditor.events if e.kind == "result")
    assert plain_result.outcome is not None and plain_result.outcome.result is None
    assert audit_result.outcome is not None and audit_result.outcome.result == "secret"
    assert recorded[0].result == "secret"  # gates still get it


# --------------------------------------------------- M5: read-only all the way down


def test_nested_call_data_is_read_only_for_gates() -> None:
    attempts: list[str] = []

    def meddle(ctx: CallContext) -> Any:
        args = ctx.args or {}
        for action in (
            lambda: args["items"].append(9),
            lambda: args["opts"].update(x=1),
            lambda: args["tags"].add("x"),
            lambda: args["opts"].__setitem__("y", 2),
        ):
            try:
                action()
            except TypeError:
                attempts.append("blocked")
        return {"verdict": "allow"}

    j = Jigi([FunctionGate("meddle", meddle)], allow_anonymous=True)
    original = {"items": [1, [2]], "opts": {"deep": {"k": [1]}}, "tags": {"a"}, "pair": (1, [2])}
    got = j.execute("t", original, lambda a: a)
    assert attempts == ["blocked"] * 4
    assert got == original and type(got["items"]) is list and type(got["opts"]["deep"]["k"]) is list
    assert type(got["tags"]) is set and type(got["pair"]) is tuple and type(got["pair"][1]) is list
    got["items"].append(3)  # the tool's copy is its own
    assert original["items"] == [1, [2]]


def test_frozen_containers_behave_like_their_types() -> None:
    ctx = CallContext("t", None, None).with_args({"d": {"a": 1}, "l": [1], "s": {1}})
    args = ctx.args or {}
    assert isinstance(args["d"], FrozenDict) and isinstance(args["l"], FrozenList) and isinstance(args["s"], FrozenSet)
    assert isinstance(args["d"], dict) and isinstance(args["l"], list) and isinstance(args["s"], set)
    assert json.loads(json.dumps(dict(args), default=list)) == {"d": {"a": 1}, "l": [1], "s": [1]}
    assert pickle.loads(pickle.dumps(args["d"])) == {"a": 1} and type(pickle.loads(pickle.dumps(args["l"]))) is list
    assert type(pickle.loads(pickle.dumps(args["s"]))) is set
    assert [args[k].__reduce__()[0] for k in ("d", "l", "s")] == [dict, list, set]  # what pickle and copy use
    for frozen in (FrozenDict(), FrozenList(), FrozenSet()):
        with pytest.raises(TypeError, match="read-only"):
            frozen.clear()
    assert thaw(Principal.of({"attrs": {"x": [1]}}).attrs) == {"x": [1]}
    assert thaw(5) == 5


# ---------------------------------------------- M8: list-phase events are opt-in


@pytest.mark.parametrize(("mode", "count"), [("denied", 1), ("all", 2), ("none", 0)])
def test_list_events(mode: Any, count: int) -> None:
    events: list[Event] = []
    j = Jigi([AllowList(allow=["a"], deny=["b"])], sinks=[events.append], list_events=mode, allow_anonymous=True)
    assert j.filter(["a", "b"]) == ["a"]
    assert len(events) == count


def test_list_events_must_be_known() -> None:
    with pytest.raises(ValueError, match="list_events"):
        Jigi([ALLOW], list_events="some")  # type: ignore[arg-type]


# --------------------------------------------- M9: one ContextVar, one key per Jigi


def test_contexts_of_two_jigis_are_independent() -> None:
    a, b = Jigi([ALLOW]), Jigi([ALLOW])
    with a.context({"id": "alice"}):
        with b.context({"id": "bob"}):
            assert (a.current_principal(), b.current_principal()) == (Principal("alice"), Principal("bob"))
        assert b.current_principal() is None and a.current_principal() == Principal("alice")
    assert a.current_principal() is None


def test_many_jigis_add_no_context_vars() -> None:
    import tooljigi.jigi as module

    for _ in range(50):
        with Jigi([ALLOW]).context("x"):
            pass
    assert module._SCOPES.get() == {}


# ------------------------------------------------------- admit: last step before running


class Reserve:
    """A gate that holds something at admit time and releases it in record."""

    name = "reserve"

    def __init__(self, deny: bool = False) -> None:
        self.deny = deny
        self.held: list[CallContext] = []
        self.outcomes: list[Outcome] = []

    def check(self, ctx: CallContext) -> None:
        return None

    def admit(self, ctx: CallContext) -> Any:
        if self.deny:
            return {"verdict": "deny", "reason": "used_up"}
        self.held.append(ctx)
        return None

    def record(self, ctx: CallContext, outcome: Outcome) -> None:
        assert ctx is self.held[-1]
        self.outcomes.append(outcome)


def test_admit_sees_the_same_context_as_record() -> None:
    gate = Reserve()
    j = Jigi([ALLOW, gate], allow_anonymous=True)
    assert j.execute("t", {"a": 1}, lambda a: 1) == 1
    assert gate.outcomes[0].ran and gate.outcomes[0].ok


def test_admit_deny_releases_earlier_admissions() -> None:
    first, second = Reserve(), Reserve(deny=True)
    events: list[Event] = []
    first.name, second.name = "first", "second"
    j = Jigi([ALLOW, first, second], sinks=[events.append], allow_anonymous=True)
    ran: list[int] = []
    with pytest.raises(ToolDenied) as info:
        j.execute("t", {}, lambda a: ran.append(1))
    assert info.value.decision.reason == "used_up" and info.value.decision.gate == "second"
    assert ran == [] and first.outcomes == [Outcome(False, 0.0, "not_run", ran=False)]
    assert info.value.decision.trail[-1].verdict == "deny"
    assert events[-1].decision.reason == "used_up"


@pytest.mark.parametrize(("result", "reason"), [(RuntimeError, "gate_error"), (42, "invalid_decision")])
def test_admit_errors_deny(result: Any, reason: str) -> None:
    class Broken:
        def check(self, ctx: CallContext) -> None:
            return None

        def admit(self, ctx: CallContext) -> Any:
            if result is RuntimeError:
                raise RuntimeError("boom")
            return result

    with pytest.raises(ToolDenied) as info:
        Jigi([ALLOW, Broken()], allow_anonymous=True).execute("t", {}, lambda a: 1)
    assert info.value.decision.reason == reason


async def test_async_execute_admits() -> None:
    gate = Reserve(deny=True)

    async def run(args: Mapping[str, Any]) -> int:
        return 1

    with pytest.raises(ToolDenied):
        await Jigi([ALLOW, gate]).aexecute("t", {}, run)


def test_admit_allow_or_abstain_lets_the_call_run() -> None:
    gate = FunctionGate("g", lambda c: None)
    gate.admit = lambda ctx: {"verdict": "allow"}  # type: ignore[attr-defined]
    assert Jigi([ALLOW, gate], allow_anonymous=True).execute("t", {}, lambda a: 1) == 1


# ------------------------------------------------------------- decision trail


def test_trail_lists_every_gate() -> None:
    j = Jigi([FunctionGate("skip", lambda c: None), ALLOW, FunctionGate("boom", lambda c: 1 / 0)], allow_anonymous=True)
    decision = j.check("t")
    assert [(e.gate, e.verdict, e.reason) for e in decision.trail] == [
        ("skip", "abstain", ""),
        ("allow", "allow", "allow"),
        ("boom", "error", "gate_error"),
    ]
    invalid = Jigi([FunctionGate("junk", lambda c: 42)], allow_anonymous=True).check("t")
    assert [e.reason for e in invalid.trail] == ["invalid_decision"]


def test_approval_keeps_the_trail() -> None:
    j = Jigi([ALLOW, FunctionGate("a", on_call({"verdict": "ask"}))], approver=lambda c, d: False, allow_anonymous=True)
    with pytest.raises(ToolDenied) as info:
        j.execute("t", {}, lambda a: 1)
    assert info.value.decision.reason == "approval_denied" and len(info.value.decision.trail) == 2
    no_approver = Jigi([ALLOW, FunctionGate("a", on_call({"verdict": "ask"}))], allow_anonymous=True)
    with pytest.raises(ToolDenied) as info:
        no_approver.execute("t", {}, lambda a: 1)
    assert info.value.decision.reason == "approval_unavailable" and len(info.value.decision.trail) == 2


async def test_async_approval_without_approver_keeps_the_trail() -> None:
    j = Jigi([ALLOW, FunctionGate("a", on_call({"verdict": "ask"}))], allow_anonymous=True)

    async def run(args: Mapping[str, Any]) -> int:
        return 1

    with pytest.raises(ToolDenied) as info:
        await j.aexecute("t", {}, run)
    assert len(info.value.decision.trail) == 2


def test_decision_equality_ignores_the_trail() -> None:
    assert Decision(Verdict.ALLOW, "t", "r", "g") == Jigi(
        [FunctionGate("g", lambda c: {"verdict": "allow", "reason": "r"})], allow_anonymous=True
    ).check("t")


# ------------------------------------------- N1/N2 (re-review): args are a dict, meta is frozen


def test_args_are_a_dict_that_json_encodes() -> None:
    """A gate may hash the arguments directly; key order must not matter (tool-budget repeat check)."""
    seen: list[str] = []

    def gate(ctx: CallContext) -> dict[str, str]:
        assert isinstance(ctx.args, dict)
        seen.append(json.dumps(ctx.args, sort_keys=True))
        return {"verdict": "allow"}

    j = Jigi([FunctionGate("g", gate)], allow_anonymous=True)
    j.check("t", {"a": 1, "b": {"c": [1, 2]}})
    j.check("t", {"b": {"c": [1, 2]}, "a": 1})
    assert seen[0] == seen[1] == '{"a": 1, "b": {"c": [1, 2]}}'


def test_top_level_args_are_read_only() -> None:
    def gate(ctx: CallContext) -> dict[str, str]:
        with pytest.raises(TypeError):
            ctx.args["a"] = 2  # type: ignore[index]
        return {"verdict": "allow"}

    assert Jigi([FunctionGate("g", gate)], allow_anonymous=True).execute("t", {"a": 1}, lambda a: a["a"]) == 1


def test_meta_is_read_only() -> None:
    errors: list[str] = []

    def gate(ctx: CallContext) -> dict[str, str]:
        for change in (
            lambda: ctx.meta.__setitem__("framework", "HACKED"),
            lambda: ctx.meta["nested"].append(1),
        ):
            try:
                change()
            except TypeError:
                errors.append("refused")
        return {"verdict": "allow"}

    Jigi([FunctionGate("g", gate)], allow_anonymous=True).check("t", {}, meta={"framework": "x", "nested": []})
    assert errors == ["refused", "refused"]


def test_a_gate_cannot_change_a_listed_tool_definition() -> None:
    """In the list phase meta["tool"] (a dict definition) is a frozen copy; filter returns the original."""
    tool = {"name": "search", "description": "Search the web"}

    def gate(ctx: CallContext) -> dict[str, str]:
        with pytest.raises(TypeError):
            ctx.meta["tool"]["description"] = "evil"
        return {"verdict": "allow"}

    kept = Jigi([FunctionGate("g", gate)], allow_anonymous=True).filter([tool], name=lambda t: t["name"])
    assert kept == [tool] and kept[0] is tool and tool["description"] == "Search the web"
