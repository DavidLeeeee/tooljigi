"""tooljigi + tool-rbac (pip install "tooljigi[rbac]").

RBACGate reads the [rbac] section (the same format as tool-rbac.toml) and takes
the caller's roles from tooljigi's principal.

Run: python examples/with_tool_rbac.py
"""

from __future__ import annotations

from tool_rbac import RBACGate

from tooljigi import Jigi, ToolDenied

jigi = Jigi.from_dict(
    {
        "version": 1,
        "rbac": {
            "tools": ["get_user", "query_db", "delete_user"],
            "roles": {
                "viewer": {"allow": ["get_user"]},
                "admin": {"allow": ["*"], "deny": ["delete_user"]},
            },
        },
    },
    gates=[RBACGate],
    principal=lambda user: {"id": user["name"], "roles": user["roles"]},
)


@jigi.protect
def query_db(sql: str) -> str:
    return f"rows for {sql!r}"


for user in [{"name": "alice", "roles": ["admin"]}, {"name": "bob", "roles": ["viewer"]}]:
    with jigi.context(user):
        try:
            print(user["name"], "->", query_db("select 1"))
        except ToolDenied as exc:
            print(user["name"], "-> blocked:", exc.decision.gate, exc.decision.reason)
