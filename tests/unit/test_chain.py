from __future__ import annotations

import logging
from dataclasses import dataclass
from enum import Enum
from typing import Any

import pytest

from tooljigi import CallContext, Decision, Principal, Verdict
from tooljigi.chain import MAX_REASON, InvalidDecision, combine, gate_ref, to_decision


class V(Enum):
    OK = "allow"


@dataclass
class VerdictObj:
    verdict: Any
    reason: Any = ""
    args: Any = None


@dataclass
class AllowedObj:
    allowed: Any
    reason: Any = None


class Reason(Enum):
    NO_RULE = "no_rule"


def test_to_decision_forms() -> None:
    d = to_decision({"verdict": "deny", "reason": "x"}, gate="g", tool="t")
    assert d == Decision(Verdict.DENY, "t", "x", "g")
    assert to_decision(VerdictObj(V.OK), gate="g", tool="t").verdict is Verdict.ALLOW  # type: ignore[union-attr]
    assert to_decision(VerdictObj(Verdict.ASK, "why"), gate="g", tool="t").reason == "why"  # type: ignore[union-attr]
    with pytest.warns(DeprecationWarning, match="only 'allowed'"):
        rbac_like = to_decision(AllowedObj(False, Reason.NO_RULE), gate="rbac", tool="t")
    assert rbac_like == Decision(Verdict.DENY, "t", "no_rule", "rbac")
    with pytest.warns(DeprecationWarning, match="only 'allowed'"):
        assert to_decision(AllowedObj(True), gate="g", tool="t").reason == "allow"  # type: ignore[union-attr]
    native = Decision(Verdict.ALLOW, "other", "r", "")
    assert to_decision(native, gate="g", tool="t") == Decision(Verdict.ALLOW, "t", "r", "g")
    long = to_decision({"verdict": "deny", "reason": "x" * 500}, gate="g", tool="t")
    assert long is not None and len(long.reason) == MAX_REASON
    assert to_decision({"verdict": "allow", "reason": 7}, gate="g", tool="t").reason == "7"  # type: ignore[union-attr]
    assert to_decision({"verdict": "allow", "args": "junk"}, gate="g", tool="t").args is None  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "raw",
    [42, "allow", {"verdict": "nope"}, {"allowed": "yes"}, VerdictObj("modify"), AllowedObj(None)],
)
def test_to_decision_invalid(raw: object) -> None:
    with pytest.raises(InvalidDecision):
        to_decision(raw, gate="g", tool="t")


def test_gate_ref() -> None:
    class Named:
        name = "custom"

        def check(self, ctx: CallContext) -> None:
            return None

        def record(self, ctx: CallContext, outcome: object) -> None: ...

    class Unnamed:
        name = ""
        record = "not callable"

        def check(self, ctx: CallContext) -> None:
            return None

    ref = gate_ref(Named())
    assert ref.name == "custom" and ref.record is not None
    other = gate_ref(Unnamed())
    assert other.name == "Unnamed" and other.record is None
    with pytest.raises(TypeError, match="not a gate"):
        gate_ref(object())


def test_combine_logs_failures(caplog: pytest.LogCaptureFixture) -> None:
    class Boom:
        def check(self, ctx: CallContext) -> None:
            raise RuntimeError("x")

    class Junk:
        def check(self, ctx: CallContext) -> int:
            return 1

    ctx = CallContext(tool="t", args={}, principal=Principal())
    with caplog.at_level(logging.ERROR, logger="tooljigi"):
        assert combine([gate_ref(Boom())], ctx).reason == "gate_error"
        assert combine([gate_ref(Junk())], ctx).reason == "invalid_decision"
    assert "raised" in caplog.text and "invalid decision" in caplog.text
