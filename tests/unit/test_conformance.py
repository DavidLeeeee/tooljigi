"""The machine-readable cases in spec/conformance.json, run against tooljigi."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tooljigi import CallContext, FunctionGate, Principal
from tooljigi.chain import combine, gate_ref

SPEC = json.loads((Path(__file__).parents[2] / "spec" / "conformance.json").read_text())


def _gate(index: int, entry: Any) -> FunctionGate:
    def check(ctx: CallContext) -> Any:
        if entry is None:
            return None
        if "raise" in entry:
            raise RuntimeError("boom")
        if "raw" in entry:
            return entry["raw"]
        return entry

    return FunctionGate(f"g{index}", check)


@pytest.mark.parametrize("case", SPEC["cases"], ids=[c["name"] for c in SPEC["cases"]])
def test_conformance(case: dict[str, Any]) -> None:
    gates = [gate_ref(_gate(i, e)) for i, e in enumerate(case["gates"])]
    ctx = CallContext(tool="t", args=case["args"], principal=Principal(), phase=case["phase"])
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


def test_spec_version() -> None:
    assert SPEC["version"] == 1
