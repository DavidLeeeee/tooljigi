"""tooljigi on its own: built-in allow list, a custom gate, approval and the kill switch.

Run: python examples/basic.py
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from tooljigi import CallContext, Decision, Event, FunctionGate, Jigi, ToolDenied


def cap_limit(ctx: CallContext) -> Any:
    """Never let a search return more than 5 rows: rewrite the argument instead of refusing."""
    if ctx.args and ctx.args.get("limit", 0) > 5:
        return {"verdict": "modify", "reason": "limit capped", "args": {**ctx.args, "limit": 5}}
    return None


def risky(ctx: CallContext) -> Any:
    """Deleting needs a human."""
    return {"verdict": "ask", "reason": "destructive"} if ctx.tool.startswith("delete_") else None


def approver(ctx: CallContext, decision: Decision) -> bool:
    answer = "y" if ctx.principal and ctx.principal.id == "boss" else "n"
    print(f"  [approval] {ctx.tool}({dict(ctx.args or {})}) by {ctx.principal and ctx.principal.id}? {answer}")
    return answer == "y"


def audit(event: Event) -> None:
    if event.kind == "decision" and event.ctx.phase == "call":
        d = event.decision
        print(f"  [audit] {d.verdict.value:<6} {event.ctx.tool:<12} {d.gate}: {d.reason}")


jigi = Jigi.from_file(
    Path(__file__).with_name("tooljigi.toml"),
    gates=[
        FunctionGate("cap", cap_limit),
        FunctionGate("risky", risky),
        FunctionGate("allow-delete", lambda c: {"verdict": "allow"} if c.tool == "delete_user" else None),
    ],
    sinks=[audit],
    principal=lambda user: {"id": user},
    approver=approver,
)


@jigi.protect
def get_user(user_id: str) -> str:
    return f"user {user_id}"


@jigi.protect
def search_docs(query: str, limit: int = 10) -> str:
    return f"{limit} results for {query!r}"


@jigi.protect
def delete_user(user_id: str) -> str:
    return f"deleted {user_id}"


for who in ["intern", "boss"]:
    print(f"{who}:")
    with jigi.context(who):
        print("  model sees:", [t.__name__ for t in jigi.filter([get_user, search_docs, delete_user])])
        print("  ->", search_docs("tooljigi", limit=100))
        try:
            print("  ->", delete_user("u42"))
        except ToolDenied as exc:
            print("  -> blocked:", exc.decision.reason)

print("kill switch on:")
os.environ["TOOLJIGI_STOP"] = "1"
with jigi.context("boss"):
    try:
        get_user("u1")
    except ToolDenied as exc:
        print("  -> blocked:", exc.decision.reason)
