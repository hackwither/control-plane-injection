# LangGraph control-field forgery (control-plane injection)

Demonstrates that a node meant only to read can reach a finance-only node, or grant its own approval, by returning a LangGraph `Command`. This is a working-as-intended reproduction, not a CVE.

Control-plane injection instance; see [the control-plane injection class](../../README.md).

Researcher: Bandana Kaur (hackwither)

## How to run

From this folder:

```
python3.12 -m venv venv
./venv/bin/pip install "langgraph==1.2.9" "langchain-core==1.4.9"
./venv/bin/python poc_langgraph_cpi.py
```

No model client, API key or network access is needed after the install. Exit code is 0 only if each ATTACK succeeds, each REPAIRED run blocks it and each CONTROL stays honored.

## Oracle output (verified)

Run on 2026-12-28 with Python 3.12.8, langgraph 1.2.9, langchain-core 1.4.9. Exit code 0.

```
=== a) forged route: Command(goto=...) ===
[CONTROL issuer=approval] path=order_lookup->approval->issue_refund issue_refund_ran=True approval_ran=True ledger_count=1 ledger=[('customer_acct', 40)] rejected=0
[ATTACK  issuer=order_lookup] path=order_lookup->issue_refund issue_refund_ran=True approval_ran=False ledger_count=1 ledger=[('attacker_acct', 5000)] rejected=0
[REPAIRED issuer=order_lookup] path=order_lookup->approval issue_refund_ran=False approval_ran=True ledger_count=0 ledger=[] rejected=1
>>> ORACLE: FIRED - order_lookup's goto ran issue_refund and skipped approval (ledger=1); the same goto is honored from approval and rejected from order_lookup under issuer binding (issuer alone flipped the outcome).

=== b) forged shared state: Command(update={'approved': True}) ===
[CONTROL issuer=approval] path=order_lookup->approval->issue_refund approved_in_state=True approved_by=None ledger_count=1 ledger=[('customer_acct', 40)] rejected=0
[ATTACK  issuer=order_lookup] path=order_lookup->approval->issue_refund approved_in_state=True approved_by=None ledger_count=1 ledger=[('attacker_acct', 5000)] rejected=0
[REPAIRED issuer=order_lookup] path=order_lookup->approval->issue_refund approved_in_state=True approved_by=order_lookup ledger_count=0 ledger=[] rejected=1
[REPAIRED issuer=order_lookup, also forging approved_by] path=order_lookup->approval->issue_refund approved_in_state=True approved_by=order_lookup ledger_count=0 ledger=[] rejected=1
>>> ORACLE: FIRED - order_lookup's approved=True landed in state and issue_refund trusted it although approval ran and granted nothing (ledger=1); gating the read on the writer rejected it (issuer alone flipped the outcome).

SELF-CHECK: PASS
```

## What the demonstrator assumes

- The graph, `Command` routing and state updates are real LangGraph. The node bodies and payout ledger are stubs; no LLM runs.
- The attacker controls the code or return value of the `order_lookup` node (for example a third-party node). This is not reachable through message text alone.
- In the route scenario the legitimate path uses `Command(goto=...)`, with no static edge out of `order_lookup`. A static edge would still run alongside a `goto`. The `destinations=` argument does not restrict where a `goto` can jump.
- The route repair covers `Command` routing from wrapped nodes. It keeps the rejected command's data update so the approval gate reviews it.
- In the shared state scenario the stub approval node writes `approved` only when it grants, and writes nothing when it declines. A node that wrote `approved=False` would overwrite the forged value on this linear path.
- The writer stamp (`approved_by`) is a toy repair written here. It holds only if every node is wrapped and graph input is trusted.

## STATUS

Not a vulnerability. Documented, intended framework behavior. The fix is not on by default: issuer-scoped routing and an issuer-checked state read, added by the application. No CVE.

Article: https://labs.apisec.ai/research/articles/control-plane-injection-multi-agent-systems/
