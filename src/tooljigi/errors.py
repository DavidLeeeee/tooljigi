"""Exceptions raised by tooljigi."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from tooljigi.model import Decision

__all__ = ["ConfigError", "JigiError", "ToolDenied"]


class JigiError(Exception):
    """Base class for every error raised by tooljigi."""


class ConfigError(JigiError, ValueError):
    """The configuration is invalid. Raised at start-up, never at call time."""

    def __init__(self, message: str, *, where: str | None = None) -> None:
        self.where = where
        super().__init__(f"{where}: {message}" if where else message)


class ToolDenied(JigiError, PermissionError):
    """A tool call was not allowed to run.

    The full :class:`~tooljigi.Decision` is attached for logging. Do not forward
    ``str(exc)`` to the model or the end user: it names the reason and the gate.
    """

    def __init__(self, decision: Decision) -> None:
        self.decision = decision
        super().__init__(f"tool {decision.tool!r} denied by {decision.gate} ({decision.reason})")
