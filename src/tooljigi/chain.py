"""Running gates and combining their verdicts."""

from __future__ import annotations

import logging
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from tooljigi.model import PRECEDENCE, CallContext, Decision, Outcome, Verdict

__all__ = ["GateRef", "combine", "gate_ref", "to_decision"]

logger = logging.getLogger("tooljigi")

SELF = "tooljigi"
MAX_REASON = 200


class InvalidDecision(ValueError):
    """A gate returned something that is not a decision."""


@dataclass(frozen=True, slots=True)
class GateRef:
    """A registered gate, reduced to what tooljigi calls on it."""

    name: str
    check: Callable[[CallContext], object]
    record: Callable[[CallContext, Outcome], object] | None
    obj: object


def gate_ref(obj: object) -> GateRef:
    """Validate that *obj* follows the gate contract (it needs a ``check(ctx)`` method)."""
    check = getattr(obj, "check", None)
    if not callable(check):
        raise TypeError(f"{type(obj).__name__} is not a gate: it needs a check(ctx) method")
    name = getattr(obj, "name", None)
    if not isinstance(name, str) or not name:
        name = type(obj).__name__
    record = getattr(obj, "record", None)
    return GateRef(name, check, record if callable(record) else None, obj)


def _text(value: object) -> str:
    value = getattr(value, "value", value)
    text = value if isinstance(value, str) else str(value)
    return text[:MAX_REASON]


def to_decision(raw: object, *, gate: str, tool: str) -> Decision | None:
    """Normalise whatever a gate returned. ``None`` means the gate abstains."""
    if raw is None:
        return None
    if isinstance(raw, Decision):
        verdict, reason, args, gate = raw.verdict, raw.reason, raw.args, raw.gate or gate
    else:
        get: Callable[[str, Any], Any]
        if isinstance(raw, Mapping):
            get = raw.get
        else:

            def get(key: str, default: Any = None) -> Any:
                return getattr(raw, key, default)

        verdict_value = get("verdict", None)
        if verdict_value is None:
            allowed = get("allowed", None)
            if not isinstance(allowed, bool):
                raise InvalidDecision(f"{type(raw).__name__} has neither 'verdict' nor a boolean 'allowed'")
            verdict = Verdict.ALLOW if allowed else Verdict.DENY
        else:
            try:
                verdict = Verdict(str(getattr(verdict_value, "value", verdict_value)))
            except ValueError:
                raise InvalidDecision(f"unknown verdict {verdict_value!r}") from None
        reason = _text(get("reason", "") or verdict.value)
        args = get("args", None)
    if verdict is Verdict.MODIFY and not isinstance(args, Mapping):
        raise InvalidDecision("a 'modify' decision needs an 'args' mapping")
    return Decision(verdict, tool, reason, gate, args if isinstance(args, Mapping) else None)


def combine(gates: Sequence[GateRef], ctx: CallContext) -> Decision:
    """Run *gates* in order and combine their verdicts.

    deny > ask > modify > allow; a deny stops the chain. A ``modify`` hands
    its new arguments to the gates after it. With no allow at all the call is
    denied (``no_gate_allowed``). A gate that raises or returns garbage denies.
    """
    current = ctx
    decided: list[Decision] = []
    modified = False
    for gate in gates:
        try:
            raw = gate.check(current)
        except Exception:
            logger.exception("tooljigi: gate %r raised; denying %r", gate.name, ctx.tool)
            return Decision(Verdict.DENY, ctx.tool, "gate_error", gate.name)
        try:
            decision = to_decision(raw, gate=gate.name, tool=ctx.tool)
        except InvalidDecision as exc:
            logger.error("tooljigi: gate %r returned an invalid decision (%s); denying", gate.name, exc)
            return Decision(Verdict.DENY, ctx.tool, "invalid_decision", gate.name)
        if decision is None:
            continue
        if decision.verdict is Verdict.DENY:
            return decision
        if decision.verdict is Verdict.MODIFY:
            if current.phase == "list":
                decision = replace(decision, verdict=Verdict.ALLOW, args=None)
            else:
                assert decision.args is not None
                current = current.with_args(decision.args)
                modified = True
        decided.append(decision)

    if not decided:
        return Decision(Verdict.DENY, ctx.tool, "no_gate_allowed", SELF)
    best = max(decided, key=lambda d: PRECEDENCE[d.verdict])
    args = current.args if modified else None
    if best.verdict in (Verdict.ASK, Verdict.MODIFY):
        return replace(best, args=args)
    return best
