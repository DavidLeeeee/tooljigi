"""The machine-readable cases in spec/conformance.json, run against tooljigi."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tooljigi import CallContext, FunctionGate, Jigi, Principal
from tooljigi.chain import combine, gate_ref

SPEC = json.loads((Path(__file__).parents[2] / "spec" / "conformance.json").read_text())


def _gate(index: int, entry: Any) -> FunctionGate:
    def check(ctx: CallContext) -> Any:
        if entry is not None and "when_args" in entry:
            return _answer(entry["then"] if dict(ctx.args or {}) == entry["when_args"] else entry["else"])
        return _answer(entry)

    return FunctionGate(f"g{index}", check)


def _answer(entry: Any) -> Any:
    if entry is None:
        return None
    if "raise" in entry:
        raise RuntimeError("boom")
    if "raw" in entry:
        return entry["raw"]
    return entry


@pytest.mark.parametrize("case", SPEC["cases"], ids=[c["name"] for c in SPEC["cases"]])
def test_conformance(case: dict[str, Any]) -> None:
    if "principal" in case:
        jigi = Jigi(
            [_gate(i, e) for i, e in enumerate(case["gates"])], allow_anonymous=case.get("allow_anonymous", False)
        )
        decision = jigi.check("t", case["args"], principal=case["principal"], phase=case["phase"])
    else:
        gates = [gate_ref(_gate(i, e)) for i, e in enumerate(case["gates"])]
        ctx = CallContext(tool="t", args=None, principal=Principal(), phase=case["phase"])
        if case["args"] is not None:
            ctx = ctx.with_args(case["args"])
        decision = combine(gates, ctx)
    expect = case["expect"]
    assert decision.verdict.value == expect["verdict"]
    if "reason" in expect:
        assert decision.reason == expect["reason"]
    if "gate" in expect:
        assert decision.gate == f"g{expect['gate']}"
    else:
        assert decision.gate == "tooljigi"
    if "args" in expect:
        assert dict(decision.args or {}) == expect["args"]
    if "trail" in expect:
        assert [entry.verdict for entry in decision.trail] == expect["trail"]


def test_spec_version() -> None:
    assert SPEC["version"] == "1.0"
    assert "revision" not in SPEC


NAMES = json.loads((Path(__file__).parents[2] / "spec" / "names.json").read_text(encoding="utf-8"))


def test_shared_name_rules() -> None:
    from tooljigi.names import Pattern, is_valid_tool_name

    assert all(is_valid_tool_name(name) for name in NAMES["valid"])
    assert not any(is_valid_tool_name(name) for name in NAMES["invalid"])
    for case in NAMES["patterns"]:
        pattern = Pattern.compile(case["pattern"])
        assert all(pattern.matches(name) for name in case["matches"])
        assert not any(pattern.matches(name) for name in case["rejects"])
    for raw in NAMES["invalid_patterns"]:
        with pytest.raises(ValueError):
            Pattern.compile(raw)
