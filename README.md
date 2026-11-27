# Agent Tool Authorization Guard

A small Python authorization layer for AI-agent tool calls — targeting
**OWASP Top 10 for LLM Applications, LLM06: Excessive Agency**: an AI agent
given more authority than any single request from it should be trusted with.

This is the third leg of a 3-part AI security portfolio, each fixing a
different point in the same attack chain:

| Project | Fixes |
|---|---|
| [`llm-output-sanitizer`](../llm-output-sanitizer) | What happens to the model's **output** once it's already been manipulated (LLM05) |
| [`llm-redteam-harness`](../llm-redteam-harness) | Whether the model's **input handling** can be manipulated in the first place (LLM01) |
| `agent-tool-guard` (this project) | What the model is **allowed to do** once it decides to act (LLM06) |

## The premise

> A prompt is not a security boundary. The model cannot reliably
> distinguish your instructions from instructions embedded in the data it
> reads. So the question is never "can the model be tricked?" — assume it
> can. The question is: if an attacker had complete control of the model's
> output, what could they do?

A tool call made by an agent is exactly like an HTTP request from whoever
is using the chat session — it needs the exact same authorization checks,
every single time, with zero exception for "the agent made this call, so
it must be legitimate."

## The vulnerability this closes (IDOR via model-supplied identity)

```python
# vulnerable — the MODEL chooses whose data to fetch
def get_invoices(user_id: str) -> list[dict]:
    return db.invoices(owner_id=user_id)
```

If an agent reads a poisoned document (indirect prompt injection) and gets
talked into calling this tool with someone else's `user_id`, the tool just
complies — there is no check at all. This is a textbook IDOR
(Insecure Direct Object Reference), delivered through an LLM instead of a
tampered URL parameter.

```python
# guarded — there is no argument for "whose data" at all
@guard.tool(name="get_invoices")
def get_invoices(session: Session) -> list[dict]:
    return db.invoices(owner_id=session.user_id)  # session.user_id comes
                                                     # from YOUR auth layer
```

`demo.py` runs both side by side and shows Alice's session reading Bob's
invoice in the vulnerable version, and shows the guarded version has no
code path by which that's even expressible.

## What the guard enforces

1. **Session-scoped identity** — `session.user_id` is resolved by your real
   auth system before the tool ever runs; it is never an argument the
   model supplies, so there's nothing for prompt injection to tamper with.
2. **Call-rate bounding** — caps tool calls per session (`max_calls_per_session`),
   closing the "runaway agent" / cost-DoS case where an agent gets stuck
   in a loop calling a tool hundreds of times.
3. **Human confirmation gate** — a tool marked `requires_confirmation=True`
   (deletes, payments, anything irreversible) refuses to run unless the
   *calling code* — not the model — explicitly passes `confirmed=True`,
   which your code should only do after showing a human the real, concrete
   action (the actual account, the actual amount — not the model's summary
   of it, which an attacker also controls).
4. **Audit logging** — every call, allowed or denied, is recorded with
   timestamp, acting user, tool name, args, and the reason, so an incident
   is reconstructable after the fact.

## Quick start

```bash
pip install pytest
python3 -m pytest -q      # 9 passed
python3 demo.py            # see the vulnerable vs. guarded pattern side by side
```

## Known limitations (stated explicitly)

- This is an authorization *pattern*, not a drop-in framework integration —
  wiring it to a real agent SDK (OpenAI function calling, Claude tool use,
  LangChain, an MCP server) means adapting the decorator to that SDK's
  tool-calling convention; the core idea (identity from session, never from
  model-supplied args) transfers directly, the plumbing doesn't.
- The confirmation gate only enforces that `confirmed=True` was passed —
  it does **not** itself render a UI showing the human the real action.
  That UI is still the integrator's responsibility; this library just
  refuses to proceed without it.
- Rate limiting here is a simple per-session counter with no time window
  (no "N calls per minute") — fine for a demo, likely too coarse for a
  production rate limiter, which would want a sliding window or token
  bucket.
- Does not sandbox code/shell execution tools — if a tool runs arbitrary
  code, that needs its own isolation (container, no network, no host
  mounts), which is a separate concern from authorization.

## Project structure

```
agent-tool-guard/
├── guard.py           # ToolGuard, Session, AuditLogEntry
├── demo.py            # vulnerable vs. guarded, side by side
├── tests/
│   └── test_guard.py  # 9 tests: identity scoping, rate limits, confirmation, audit log
└── README.md
```

## Maps to

- **OWASP Top 10 for LLM Applications** — LLM06 (Excessive Agency, primary)
- Design rules followed: "the model's identity is not the user's identity",
  "least authority per tool", "gate irreversible actions on a human",
  "bound the loop" — standard secure-agent-design guidance for any system
  where an LLM is allowed to call real tools.
