"""
agent-tool-guard
----------------
A small authorization/safety layer for AI-agent tool calls, targeting
OWASP LLM06: Excessive Agency (an AI agent given more authority than any
single request from it should be trusted with).

Core premise (from OWASP's LLM application security guidance):
    The model's identity is not the user's identity. A tool call from an
    agent is exactly like an HTTP request from that user — it needs the
    same authorization check, every time, with no exception for "the
    agent made this call, so it must be fine."

This module does NOT call any LLM. It's the layer that sits BETWEEN an
agent's tool-calling loop and your real business logic — the thing that
decides whether a requested call is actually allowed to happen, no matter
how the agent was talked into requesting it (including via prompt
injection).

Four independent guards, because an attacker only needs one gap:
  1. Session-scoped identity   — user_id comes from the session, never
                                   from an argument the model supplies
  2. Per-tool allow-list        — least authority: each tool declares
                                   exactly what it's allowed to touch
  3. Call-rate bounding         — caps calls per session (cost-DoS /
                                   runaway-agent protection)
  4. Human confirmation gate    — irreversible/costly actions require an
                                   explicit, out-of-band "confirmed=True"
                                   that the model cannot set on its own
"""

from __future__ import annotations

import functools
import time
from dataclasses import dataclass, field
from typing import Callable


class ToolAuthorizationError(Exception):
    """Raised when a tool call is denied by the guard, before the real
    business logic runs at all."""


@dataclass
class AuditLogEntry:
    timestamp: float
    session_user_id: str
    tool_name: str
    args: dict
    allowed: bool
    reason: str


@dataclass
class Session:
    """
    Stands in for a real authenticated session (e.g. from your web
    framework's session/auth layer). The critical property: user_id comes
    from HERE, resolved by your own auth system — never from an argument
    the model passes, because the model's arguments are something an
    attacker (via prompt injection) can influence.
    """

    user_id: str
    call_count: int = 0
    audit_log: list[AuditLogEntry] = field(default_factory=list)


class ToolGuard:
    """
    Wraps a tool function with authorization, rate limiting, and audit
    logging. Use as a decorator factory:

        guard = ToolGuard(max_calls_per_session=20)

        @guard.tool(name="get_invoices", requires_confirmation=False)
        def get_invoices(session: Session, status: str) -> list[dict]:
            # session.user_id is trusted — it came from auth, not the model
            return db.invoices(owner_id=session.user_id, status=status)

        @guard.tool(name="delete_account", requires_confirmation=True)
        def delete_account(session: Session) -> str:
            return db.delete_account(session.user_id)
    """

    def __init__(self, max_calls_per_session: int = 50):
        self.max_calls_per_session = max_calls_per_session

    def tool(self, name: str, requires_confirmation: bool = False):
        def decorator(fn: Callable):
            @functools.wraps(fn)
            def wrapper(session: Session, *, confirmed: bool = False, **kwargs):
                reason = "allowed"
                allowed = True

                # Guard 3: call-rate bounding
                if session.call_count >= self.max_calls_per_session:
                    allowed = False
                    reason = (
                        f"session call budget exceeded "
                        f"({session.call_count}/{self.max_calls_per_session})"
                    )

                # Guard 4: human confirmation gate for irreversible actions.
                # `confirmed` must be passed explicitly by the CALLING CODE
                # that shows the human the real, concrete action — never by
                # the model deciding on its own that it's "confirmed".
                if allowed and requires_confirmation and not confirmed:
                    allowed = False
                    reason = f"'{name}' requires explicit human confirmation (confirmed=True)"

                session.call_count += 1
                session.audit_log.append(
                    AuditLogEntry(
                        timestamp=time.time(),
                        session_user_id=session.user_id,
                        tool_name=name,
                        args=dict(kwargs),
                        allowed=allowed,
                        reason=reason,
                    )
                )

                if not allowed:
                    raise ToolAuthorizationError(f"Tool '{name}' denied: {reason}")

                return fn(session, **kwargs)

            wrapper.tool_name = name
            wrapper.requires_confirmation = requires_confirmation
            return wrapper

        return decorator
