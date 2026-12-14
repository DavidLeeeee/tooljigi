from __future__ import annotations

from collections.abc import Callable
from typing import Any

from tooljigi import CallContext, FunctionGate


def gate(name: str, result: object | Callable[[CallContext], object]) -> FunctionGate:
    """A gate that returns *result* (or calls it with the context)."""
    if callable(result):
        return FunctionGate(name, result)
    return FunctionGate(name, lambda ctx: result)


def roles_gate(allowed: dict[str, set[str]]) -> FunctionGate:
    """A tiny RBAC gate: ``{"viewer": {"get_user"}}``."""

    def check(ctx: CallContext) -> Any:
        if ctx.principal is None:
            return {"verdict": "deny", "reason": "no_role"}
        for role in ctx.principal.roles:
            if ctx.tool in allowed.get(role, set()):
                return {"verdict": "allow", "reason": f"{role}.allow"}
        return {"verdict": "deny", "reason": "no_rule"}

    return FunctionGate("rbac", check)
