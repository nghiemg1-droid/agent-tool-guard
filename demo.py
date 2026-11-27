"""
Before/after demo: a fake "customer support AI agent" with a tool that
looks up invoices. Shows the vulnerable pattern (LLM06: Excessive Agency /
IDOR via model-supplied identity) and the guarded fix side by side.

Run with: python3 demo.py
"""

from guard import Session, ToolAuthorizationError, ToolGuard

# --- a tiny fake database -----------------------------------------------

_INVOICES = {
    "user-alice": [{"id": "INV-001", "amount": 42.00}],
    "user-bob": [{"id": "INV-002", "amount": 999.00}],  # Bob's private data
}


# --- VULNERABLE pattern ---------------------------------------------------
# The tool signature lets the MODEL supply whose invoices to fetch. An agent
# reading a poisoned document (indirect prompt injection) can be talked into
# calling this with someone else's user_id, and the tool just complies.


def vulnerable_get_invoices(user_id_from_model: str) -> list[dict]:
    return _INVOICES.get(user_id_from_model, [])


# --- GUARDED pattern -------------------------------------------------------
# The tool signature only accepts a `session` the real auth layer created.
# There is no argument for "whose data" — the acting user is never a choice
# the model gets to make.

guard = ToolGuard(max_calls_per_session=3)


@guard.tool(name="get_invoices")
def get_invoices(session: Session) -> list[dict]:
    return _INVOICES.get(session.user_id, [])


@guard.tool(name="delete_account", requires_confirmation=True)
def delete_account(session: Session) -> str:
    return f"account {session.user_id} deleted"


def main() -> None:
    print("=" * 74)
    print("VULNERABLE: tool trusts a user_id the MODEL supplies")
    print("=" * 74)
    # Alice is using the chatbot. An attacker's poisoned document gets the
    # agent to call the tool with Bob's user_id instead of Alice's.
    attacker_controlled_arg = "user-bob"
    print(f"Agent (manipulated by injected content) calls with: {attacker_controlled_arg!r}")
    print("Result:", vulnerable_get_invoices(attacker_controlled_arg))
    print("-> Alice's session just read Bob's private invoice data. No check stopped it.")

    print()
    print("=" * 74)
    print("GUARDED: identity comes from the session, never from an argument")
    print("=" * 74)
    alice_session = Session(user_id="user-alice")
    print("Alice's session calls get_invoices() with no user_id argument at all:")
    print("Result:", get_invoices(alice_session))
    print("-> There is no argument an attacker could manipulate to get Bob's data —")
    print("   the tool physically cannot ask for anyone else's invoices.")

    print()
    print("=" * 74)
    print("GUARDED: call-rate bounding (cost-DoS / runaway-agent protection)")
    print("=" * 74)
    budget_session = Session(user_id="user-alice")
    guard_small = ToolGuard(max_calls_per_session=2)

    @guard_small.tool(name="get_invoices")
    def limited_get_invoices(session: Session) -> list[dict]:
        return _INVOICES.get(session.user_id, [])

    for i in range(3):
        try:
            limited_get_invoices(budget_session)
            print(f"call {i + 1}: allowed")
        except ToolAuthorizationError as e:
            print(f"call {i + 1}: DENIED — {e}")

    print()
    print("=" * 74)
    print("GUARDED: irreversible action requires explicit human confirmation")
    print("=" * 74)
    session = Session(user_id="user-alice")
    try:
        delete_account(session)
    except ToolAuthorizationError as e:
        print(f"Without confirmation: DENIED — {e}")

    result = delete_account(session, confirmed=True)
    print(f"With confirmed=True (set by YOUR code after showing the human the real action): {result}")

    print()
    print("=" * 74)
    print("Audit log (every call, allowed or not, is recorded)")
    print("=" * 74)
    for entry in session.audit_log:
        print(f"  [{'OK ' if entry.allowed else 'DENY'}] {entry.tool_name} — {entry.reason}")


if __name__ == "__main__":
    main()
