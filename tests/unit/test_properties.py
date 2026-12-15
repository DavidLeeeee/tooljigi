"""The combining rule, checked against a reference implementation on random gate sequences."""

from __future__ import annotations

from typing import Any

from hypothesis import given, settings
from hypothesis import strategies as st

from tooljigi import CallContext, FunctionGate, Principal
from tooljigi.chain import combine, gate_ref

RANK = {"deny": 3, "ask": 2, "modify": 1, "allow": 0}

ENTRY = st.one_of(
    st.none(),
    st.sampled_from(["allow", "deny", "ask"]).map(lambda v: {"verdict": v}),
    st.integers(0, 9).map(lambda n: {"verdict": "modify", "args": {"n": n}}),
)


def reference(entries: list[Any], phase: str) -> tuple[str, int | None, str | None]:
    """The rule written out plainly: (verdict, deciding gate, reason or None)."""
    seen: list[tuple[str, int]] = []
    for index, entry in enumerate(entries):
        if entry is None:
            continue
        verdict = entry["verdict"]
        if verdict == "deny":
            return "deny", index, None
        if verdict == "modify" and phase == "list":
            verdict = "allow"
        seen.append((verdict, index))
    modifies = [(i, e) for i, e in enumerate(entries) if e is not None and e["verdict"] == "modify"]
    if phase == "list":
        modifies = []
    if modifies:  # every gate runs again on the final arguments
        final = modifies[-1][1]["args"]
        for index, entry in modifies:
            if entry["args"] != final:
                return "deny", index, "modify_unstable"
    if not any(verdict in ("allow", "modify") for verdict, _ in seen):
        return "deny", None, "no_gate_allowed"
    best = max(seen, key=lambda pair: RANK[pair[0]])
    if modifies and best[0] != "ask":
        return "modify", modifies[-1][0], None
    return best[0], best[1], None


@settings(max_examples=400)
@given(st.lists(ENTRY, max_size=6), st.sampled_from(["list", "call"]))
def test_combine_matches_reference(entries: list[Any], phase: str) -> None:
    gates = [gate_ref(FunctionGate(f"g{i}", lambda ctx, e=e: e)) for i, e in enumerate(entries)]
    ctx = CallContext(tool="t", args={} if phase == "call" else None, principal=Principal(), phase=phase)  # type: ignore[arg-type]
    decision = combine(gates, ctx)
    verdict, index, reason = reference(entries, phase)
    assert decision.verdict.value == verdict
    assert decision.gate == (f"g{index}" if index is not None else "tooljigi")
    if reason is not None:
        assert decision.reason == reason
    if verdict != "deny" and phase == "call":
        modifies = [e for e in entries if e is not None and e["verdict"] == "modify"]
        if modifies:
            assert dict(decision.args or {}) == modifies[-1]["args"]
    first_pass = min(len(decision.trail), len(entries))
    assert [entry.gate for entry in decision.trail[:first_pass]] == [f"g{i}" for i in range(first_pass)]


@given(st.text(max_size=30))
def test_any_tool_name_is_decided(name: str) -> None:
    from tooljigi import Jigi

    decision = Jigi([FunctionGate("all", lambda c: {"verdict": "allow"})]).check(name)
    assert isinstance(decision.allowed, bool)
