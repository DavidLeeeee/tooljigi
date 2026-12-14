"""FastMCP server guarded by tooljigi (pip install "tooljigi[fastmcp]").

Run: python examples/fastmcp_server.py
Over stdio there is no access token, so unauthenticated callers get the "viewer" role here.
"""

from __future__ import annotations

from typing import Any

from fastmcp import FastMCP

from tooljigi import CallContext, FunctionGate, Jigi
from tooljigi.adapters.fastmcp import JigiMiddleware

ROLES = {"viewer": {"get_user", "search"}, "admin": {"get_user", "search", "delete_user"}}


def rbac(ctx: CallContext) -> Any:
    roles = ctx.principal.roles if ctx.principal else ()
    return {"verdict": "allow"} if any(ctx.tool in ROLES.get(r, ()) for r in roles) else None


def principal(token: Any) -> Any:
    if token is None:
        return {"id": "local", "roles": ["viewer"]}
    return {"id": token.client_id, "roles": token.claims.get("roles", [])}


jigi = Jigi([FunctionGate("rbac", rbac)], principal=principal)
mcp = FastMCP("tooljigi-demo")
mcp.add_middleware(JigiMiddleware(jigi))


@mcp.tool
def get_user(user_id: str) -> dict[str, str]:
    """Look up a user."""
    return {"id": user_id, "name": "Alice"}


@mcp.tool
def delete_user(user_id: str) -> str:
    """Delete a user. Hidden from and blocked for viewers."""
    return f"deleted {user_id}"


if __name__ == "__main__":
    mcp.run()
