"""Running gates and combining their verdicts."""

from __future__ import annotations

import logging
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any

from tooljigi.model import PRECEDENCE, CallContext, Decision, Outcome, TrailEntry, Verdict

__all__ = ["GateRef", "combine", "gate_ref", "log_failure", "to_decision"]

logger = logging.getLogger("tooljigi")

SELF = "tooljigi"
MAX_REASON = 200


def log_failure(message: str, *args: object) -> None:
    """Log the exception being handled without its text.

    Gate, approver, resolver and sink exceptions may quote call arguments (tokens,
    passwords), so ERROR names only the exception type; the traceback, with the
    message, is logged at DEBUG.
    """
    exc = sys.exc_info()[1]
    logger.error("tooljigi: " + message + " (%s)", *args, type(exc).__name__ if exc is not None else "error")
    logger.debug("tooljigi: details of the failure above", exc_info=exc is not None)


class InvalidDecision(ValueError):
    """A gate returned something that is not a decision."""


@dataclass(frozen=True, slots=True)
class GateRef:
    """A registered gate, reduced to what tooljigi calls on it."""

    name: str
    check: Callable[[CallContext], object]
    record: Callable[[CallContext, Outcome], object] | None
    obj: object
    admit: Callable[[CallContext], object] | None = None


def gate_ref(obj: object) -> GateRef:
    """Validate that *obj* follows the gate contract (it needs a ``check(ctx)`` method)."""
    check = getattr(obj, "check", None)
    if not callable(check):
        raise TypeError(f"{type(obj).__name__} is not a gate: it needs a check(ctx) method")
    name = getattr(obj, "name", None)
    if not isinstance(name, str) or not name:
        name = type(obj).__name__
    record = getattr(obj, "record", None)
    admit = getattr(obj, "admit", None)
    return GateRef(name, check, record if callable(record) else None, obj, admit if callable(admit) else None)


def _text(value: object) -> str:
    value = getattr(value, "value", value)
    text = value if isinstance(value, str) else str(value)
    return text[:MAX_REASON]


def to_decision(raw: object, *, gate: str, tool: str) -> Decision | None:
    """Normalise whatever a gate returned. ``None`` means the gate abstains."""
    if raw is None:
        return None
    if isinstance(raw, Decision):
        try:
            verdict = Verdict(str(getattr(raw.verdict, "value", raw.verdict)))
        except ValueError:
            raise InvalidDecision(f"unknown verdict {raw.verdict!r}") from None
        reason = _text(raw.reason or verdict.value)
        args = raw.args
        gate = raw.gate if isinstance(raw.gate, str) and raw.gate else gate
    else:
        get: Callable[[str, Any], Any]
        if isinstance(raw, Mapping):
            get = raw.get
        else:

            def get(key: str, default: Any = None) -> Any:
                return getattr(raw, key, default)

        verdict_value = get("verdict", None)
        if verdict_value is None:
            hint = (
                " (since tooljigi 1.0 a bare 'allowed' is refused: return a 'verdict')"
                if get("allowed", None) is not None
                else ""
            )
            raise InvalidDecision(f"{type(raw).__name__} has no 'verdict'{hint}")
        try:
            verdict = Verdict(str(getattr(verdict_value, "value", verdict_value)))
        except ValueError:
            raise InvalidDecision(f"unknown verdict {verdict_value!r}") from None
        reason = _text(get("reason", "") or verdict.value)
        args = get("args", None)
    if verdict is Verdict.MODIFY and not isinstance(args, Mapping):
        raise InvalidDecision("a 'modify' decision needs an 'args' mapping")
    return Decision(verdict, tool, reason, gate, args if isinstance(args, Mapping) else None)


_AUTHORITY = (Verdict.ALLOW, Verdict.MODIFY)


def _run(
    gates: Sequence[GateRef], ctx: CallContext, *, recheck: bool
) -> tuple[Decision | None, list[Decision], CallContext, list[TrailEntry]]:
    """One pass over the gates. Returns (a final deny or None, the verdicts, the last context, the trail)."""
    current = ctx
    decided: list[Decision] = []
    trail: list[TrailEntry] = []
    for gate in gates:
        try:
            raw = gate.check(current)
        except Exception:
            log_failure("gate %r raised; denying %r", gate.name, ctx.tool)
            trail.append(TrailEntry(gate.name, "error", "gate_error"))
            return Decision(Verdict.DENY, ctx.tool, "gate_error", gate.name), decided, current, trail
        try:
            decision = to_decision(raw, gate=gate.name, tool=ctx.tool)
        except InvalidDecision as exc:
            logger.error("tooljigi: gate %r returned an invalid decision (%s); denying", gate.name, exc)
            trail.append(TrailEntry(gate.name, "error", "invalid_decision"))
            return Decision(Verdict.DENY, ctx.tool, "invalid_decision", gate.name), decided, current, trail
        if decision is None:
            trail.append(TrailEntry(gate.name, "abstain"))
            continue
        trail.append(TrailEntry(gate.name, decision.verdict.value, decision.reason))
        if decision.verdict is Verdict.DENY:
            return decision, decided, current, trail
        if decision.verdict is Verdict.MODIFY:
            new_args = decision.args
            assert new_args is not None
            if current.phase == "list":
                decision = replace(decision, verdict=Verdict.ALLOW, args=None)
            elif recheck:
                if current.with_args(new_args).args != current.args:
                    logger.error("tooljigi: gate %r changed the arguments again on the re-check; denying", gate.name)
                    trail[-1] = TrailEntry(gate.name, "error", "modify_unstable")
                    return Decision(Verdict.DENY, ctx.tool, "modify_unstable", gate.name), decided, current, trail
            else:
                current = current.with_args(new_args)
        decided.append(decision)
    return None, decided, current, trail


def combine(gates: Sequence[GateRef], ctx: CallContext) -> Decision:
    """Run *gates* in order and combine their verdicts.

    deny > ask > modify > allow; a deny stops the chain. A call needs at least
    one ``allow`` (or ``modify``): ``ask`` alone only adds a condition, so with
    no allow the call is denied (``no_gate_allowed``). If a gate changed the
    arguments (``modify``), every gate runs once more on the final arguments,
    so no gate's earlier allow is based on arguments that are no longer the
    ones that run; a gate changing them again is denied (``modify_unstable``).
    A gate that raises or returns garbage denies.
    """
    denied, decided, current, trail = _run(gates, ctx, recheck=False)
    modifier = next((d for d in reversed(decided) if d.verdict is Verdict.MODIFY), None)
    if denied is None and modifier is not None:
        denied, decided, current, second = _run(gates, current, recheck=True)
        trail.extend(second)
    if denied is not None:
        return replace(denied, trail=tuple(trail))
    if not any(d.verdict in _AUTHORITY for d in decided):
        return Decision(Verdict.DENY, ctx.tool, "no_gate_allowed", SELF, trail=tuple(trail))
    best = max(decided, key=lambda d: PRECEDENCE[d.verdict])
    if modifier is None:
        return replace(best, args=None, trail=tuple(trail))
    if best.verdict is Verdict.ASK:
        return replace(best, args=current.args, trail=tuple(trail))
    return replace(modifier, verdict=Verdict.MODIFY, args=current.args, trail=tuple(trail))
