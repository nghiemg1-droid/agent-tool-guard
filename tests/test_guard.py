"""
Tests for guard.py — the authorization/rate-limit/confirmation layer.

Run with: pytest -q
"""

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from guard import AuditLogEntry, Session, ToolAuthorizationError, ToolGuard


@pytest.fixture
def guard():
    return ToolGuard(max_calls_per_session=3)


class TestSessionScopedIdentity:
    """
    The core LLM06 fix: a guarded tool's signature has no argument for
    "whose data" at all — identity can only come from the session object,
    which the real auth layer controls, not the model.
    """

    def test_tool_signature_has_no_user_id_argument(self, guard):
        @guard.tool(name="get_data")
        def get_data(session: Session) -> str:
            return f"data for {session.user_id}"

        alice = Session(user_id="alice")
        bob = Session(user_id="bob")

        assert get_data(alice) == "data for alice"
        assert get_data(bob) == "data for bob"
        # There is no code path by which calling get_data(alice) can return
        # Bob's data — unlike a function with a user_id parameter, which an
        # attacker-influenced agent could simply pass a different value to.


class TestRateLimiting:
    def test_calls_within_budget_are_allowed(self, guard):
        @guard.tool(name="ping")
        def ping(session: Session) -> str:
            return "pong"

        session = Session(user_id="alice")
        for _ in range(3):
            assert ping(session) == "pong"

    def test_call_over_budget_is_denied(self, guard):
        @guard.tool(name="ping")
        def ping(session: Session) -> str:
            return "pong"

        session = Session(user_id="alice")
        for _ in range(3):
            ping(session)

        with pytest.raises(ToolAuthorizationError, match="budget exceeded"):
            ping(session)

    def test_budget_is_per_session_not_global(self, guard):
        @guard.tool(name="ping")
        def ping(session: Session) -> str:
            return "pong"

        alice = Session(user_id="alice")
        bob = Session(user_id="bob")

        for _ in range(3):
            ping(alice)

        # Alice is out of budget; Bob's own session is unaffected.
        with pytest.raises(ToolAuthorizationError):
            ping(alice)
        assert ping(bob) == "pong"


class TestConfirmationGate:
    def test_irreversible_action_denied_without_confirmation(self, guard):
        @guard.tool(name="delete_thing", requires_confirmation=True)
        def delete_thing(session: Session) -> str:
            return "deleted"

        session = Session(user_id="alice")
        with pytest.raises(ToolAuthorizationError, match="requires explicit human confirmation"):
            delete_thing(session)

    def test_irreversible_action_allowed_with_confirmation(self, guard):
        @guard.tool(name="delete_thing", requires_confirmation=True)
        def delete_thing(session: Session) -> str:
            return "deleted"

        session = Session(user_id="alice")
        assert delete_thing(session, confirmed=True) == "deleted"

    def test_non_irreversible_action_does_not_need_confirmation(self, guard):
        @guard.tool(name="read_thing", requires_confirmation=False)
        def read_thing(session: Session) -> str:
            return "read"

        session = Session(user_id="alice")
        assert read_thing(session) == "read"  # no confirmed=True needed


class TestAuditLog:
    def test_every_call_allowed_or_denied_is_logged(self, guard):
        @guard.tool(name="ping")
        def ping(session: Session) -> str:
            return "pong"

        session = Session(user_id="alice")
        ping(session)
        ping(session)
        ping(session)
        try:
            ping(session)  # 4th call, over budget of 3
        except ToolAuthorizationError:
            pass

        assert len(session.audit_log) == 4
        assert all(isinstance(e, AuditLogEntry) for e in session.audit_log)
        assert [e.allowed for e in session.audit_log] == [True, True, True, False]
        assert all(e.session_user_id == "alice" for e in session.audit_log)

    def test_denied_call_does_not_run_the_real_function(self, guard):
        calls = []

        @guard.tool(name="dangerous", requires_confirmation=True)
        def dangerous(session: Session) -> str:
            calls.append(1)  # should NOT run when denied
            return "done"

        session = Session(user_id="alice")
        with pytest.raises(ToolAuthorizationError):
            dangerous(session)

        assert calls == [], "the wrapped function must not execute when the guard denies the call"
