"""tooljigi (툴지기, "tool gatekeeper"): combine lightweight gates for AI agent tool calls.

Every gate package (tool-rbac, tool-logger, tool-budget, ...) also works on its
own. tooljigi chains the ones you register, enforces them at three points
(tool list, right before a call, after a call) and plugs into FastMCP,
LangGraph and LangChain with one adapter each. Zero runtime dependencies.

Quick start::

    from tooljigi import Jigi

    jigi = Jigi.from_file("tooljigi.toml", gates=[...], principal=lambda user: user.roles)

    @jigi.protect
    def delete_user(user_id: str) -> None: ...

    with jigi.context(current_user):
        visible = jigi.filter(all_tools)
        delete_user("u1")          # raises ToolDenied unless a gate allows it
"""

import logging

from tooljigi._version import __version__
from tooljigi.builtins import AllowList, FunctionGate, KillSwitch
from tooljigi.config import Config, load_config, parse_config
from tooljigi.errors import ConfigError, JigiError, ToolDenied
from tooljigi.jigi import DEFAULT_DENY_MESSAGE, Jigi
from tooljigi.model import CallContext, Decision, Event, Outcome, Principal, TrailEntry, Verdict

logging.getLogger("tooljigi").addHandler(logging.NullHandler())

__all__ = [
    "DEFAULT_DENY_MESSAGE",
    "AllowList",
    "CallContext",
    "Config",
    "ConfigError",
    "Decision",
    "Event",
    "FunctionGate",
    "Jigi",
    "JigiError",
    "KillSwitch",
    "Outcome",
    "Principal",
    "ToolDenied",
    "TrailEntry",
    "Verdict",
    "__version__",
    "load_config",
    "parse_config",
]
