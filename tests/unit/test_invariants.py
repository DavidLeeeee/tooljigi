"""Invariants the code review asked for, checked on random input.

1. A valid tool name reaches every gate unchanged.
2. The arguments the gates last saw are exactly the arguments the tool runs with.
3. The arguments the approver saw are exactly the arguments the tool runs with.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from tooljigi import CallContext, Decision, FunctionGate, Jigi
from tooljigi.names import MAX_NAME_LENGTH

NAMES = st.from_regex(r"[A-Za-z0-9_.:/\-]+", fullmatch=True).filter(lambda n: len(n) <= MAX_NAME_LENGTH)
LONG_NAMES = st.integers(1, MAX_NAME_LENGTH).map(lambda n: ("a_" * n)[:n])
KEYS = st.sampled_from(["path", "force", "limit", "user", "extra"])
VALUES = st.one_of(st.integers(), st.text(max_size=5), st.lists(st.integers(), max_size=3), st.booleans())
ARGS = st.dictionaries(KEYS, VALUES, max_size=5)
# A gate either stays silent, allows, or rewrites the arguments (drop some keys, set others).
CHANGES = st.one_of(
    st.none(),
    st.just("allow"),
    st.tuples(st.frozensets(KEYS, max_size=2), st.dictionaries(KEYS, VALUES, max_size=2)),
)


def rewriting_gate(index: int, change: Any, seen: list[dict[str, Any]]) -> FunctionGate:
    def check(ctx: CallContext) -> Any:
        if ctx.phase != "call":
            return None
        seen.append({"gate": index, "args": dict(ctx.args or {})})
        if change is None:
            return None
        if change == "allow":
            return {"verdict": "allow"}
        drop, put = change
        current = dict(ctx.args or {})
        target = {k: v for k, v in current.items() if k not in drop} | put
        return None if target == current else {"verdict": "modify", "args": target}

    return FunctionGate(f"g{index}", check)


@settings(max_examples=300)
@given(st.one_of(NAMES, LONG_NAMES))
def test_valid_names_reach_gates_unchanged(name: str) -> None:
    seen: list[str] = []
    j = Jigi([FunctionGate("look", lambda c: seen.append(c.tool) or {"verdict": "allow"})], allow_anonymous=True)
    decision = j.check(name, {})
    assert seen == [name] and decision.tool == name and decision.allowed


@settings(max_examples=300)
@given(ARGS, st.lists(CHANGES, min_size=1, max_size=4))
def test_tool_runs_with_what_the_gates_last_saw(args: dict[str, Any], changes: list[Any]) -> None:
    seen: list[dict[str, Any]] = []
    gates = [FunctionGate("allow", lambda c: {"verdict": "allow"})]
    gates += [rewriting_gate(i, change, seen) for i, change in enumerate(changes)]
    j = Jigi(gates)
    decision = j.check("t", args)
    seen.clear()
    ran: list[dict[str, Any]] = []
    try:
        j.execute("t", args, lambda final: ran.append(dict(final)))
    except Exception:  # a denied call must not have run
        assert ran == [] and not decision.allowed
        return
    assert decision.allowed and len(ran) == 1
    last_pass = seen[-len(changes) :]
    assert all(entry["args"] == ran[0] for entry in last_pass)


@settings(max_examples=200)
@given(ARGS, st.lists(CHANGES, min_size=1, max_size=3))
def test_approver_sees_what_runs(args: dict[str, Any], changes: list[Any]) -> None:
    approved: list[dict[str, Any]] = []

    def approver(ctx: CallContext, decision: Decision) -> bool:
        approved.append(dict(ctx.args or {}))
        return True

    gates = [FunctionGate("allow", lambda c: {"verdict": "allow"})]
    gates += [rewriting_gate(i, change, []) for i, change in enumerate(changes)]
    gates.append(FunctionGate("ask", lambda c: {"verdict": "ask"} if c.phase == "call" else None))
    ran: list[Mapping[str, Any]] = []
    try:
        Jigi(gates, approver=approver).execute("t", args, lambda final: ran.append(dict(final)))
    except Exception:  # unstable rewrites are denied before anyone is asked
        assert ran == []
        return
    assert approved == [dict(ran[0])]


@settings(max_examples=200)
@given(
    st.dictionaries(st.sampled_from(["path", "force"]), st.booleans() | st.text(max_size=3), max_size=2),
    st.frozensets(st.sampled_from(["path", "force"])),
)
def test_protect_runs_with_what_the_gates_last_saw(args: dict[str, Any], drop: frozenset[str]) -> None:
    final_seen: list[dict[str, Any]] = []

    def strip(ctx: CallContext) -> Any:
        if ctx.phase != "call":
            return None
        final_seen.append(dict(ctx.args or {}))
        current = dict(ctx.args or {})
        target = {k: v for k, v in current.items() if k not in drop}
        return None if target == current else {"verdict": "modify", "args": target}

    j = Jigi(
        [FunctionGate("allow", lambda c: {"verdict": "allow"}), FunctionGate("strip", strip)], allow_anonymous=True
    )

    @j.protect
    def tool(path: Any = "default", force: Any = False) -> dict[str, Any]:
        return {"path": path, "force": force}

    got = tool(**args)
    expected = {"path": "default", "force": False} | {k: v for k, v in args.items() if k not in drop}
    assert got == expected
    assert {k: v for k, v in got.items() if k in final_seen[-1]} == final_seen[-1]
