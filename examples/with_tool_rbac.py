"""tooljigi + tool-rbac 1.0 (pip install "tooljigi[rbac]").

tool-rbac's Decision already follows the connection contract (it has a boolean
``allowed``), so a one-line FunctionGate is enough. Later tool-rbac releases
ship an RBACGate that does the same.

Run: python examples/with_tool_rbac.py
"""

from __future__ import annotations

from tool_rbac import ToolGuard

from tooljigi import FunctionGate, Jigi, ToolDenied

guard = ToolGuard.from_dict(
    {
        "version": 1,
        "tools": ["get_user", "query_db", "delete_user"],
        "roles": {
            "viewer": {"allow": ["get_user"]},
            "admin": {"allow": ["*"], "deny": ["delete_user"]},
        },
    },
    resolve_roles=lambda roles: roles,
)

rbac = FunctionGate("rbac", lambda ctx: guard.check(ctx.tool, roles=list(ctx.principal.roles) if ctx.principal else []))
jigi = Jigi([rbac], principal=lambda user: {"id": user["name"], "roles": user["roles"]})


@jigi.protect
def query_db(sql: str) -> str:
    return f"rows for {sql!r}"


for user in [{"name": "alice", "roles": ["admin"]}, {"name": "bob", "roles": ["viewer"]}]:
    with jigi.context(user):
        try:
            print(user["name"], "->", query_db("select 1"))
        except ToolDenied as exc:
            print(user["name"], "-> blocked:", exc.decision.gate, exc.decision.reason)
