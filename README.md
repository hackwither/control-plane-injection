# Control-Plane Injection: forging the fields that steer a multi-agent system

Bandana Kaur (hackwither), APIsec Labs

Writeup: https://labs.apisec.ai/research/control-plane-injection-multi-agent-systems

![writeup](https://img.shields.io/badge/writeup-APIsec%20Labs-1f6feb) ![no LLM in the loop](https://img.shields.io/badge/LLM%20required-no-informational)

This repository demonstrates Control-Plane Injection, a class of attack in which a low-privilege peer forges a control-plane field that the framework acts on without checking who issued it. No prompt injection is necessary since the attack path does not require an LLM to mediate it.

## Overview

A multi-agent framework moves two separable things between agents and peers:

- the sender of a message (who transmitted it), and
- control-plane fields the message carries: which agent runs next, whether the loop terminates, the remaining step budget, writes to shared state.

The sender of a message is not always the issuer of a field. When the framework reads a control-plane field out of a peer's message and acts on it without checking that the issuer is the trusted control plane, a low-privilege peer steers the system.

```
peer message:  issuer = peer:reader        (who sent it)
               body   = "here is the FAQ"  (data plane)
               control= { route: admin }   (control plane, trusted blindly)

framework:     acts on control.route  without checking issuer == control-plane
               ->  runs the privileged agent the peer named
```

The fix is issuer separation: a control-plane field is honored only when its issuer is the trusted control plane; a peer-issued control field is rejected.

## Threat model

- Attacker capability: control of one low-privilege participant that can emit a message into the system (a sub-agent, an A2A network peer, or an MCP server the host has connected). The attacker does not control the orchestrator, the host application, or any privileged agent.
- Precondition: the framework reads a control-plane field from participant-supplied data and acts on it without binding that field to an authenticated issuer.
- Boundary crossed: issuer versus sender. The field's value is trusted as if the control plane set it, when a peer set it.
- Out of scope: no prompt injection or model manipulation is required; this is not an LLM exploit. Participants the framework already treats as fully trusted are out of scope.

## Affected targets (real-world instances)

Each instance is a separate repo or advisory folder with its own verified PoC. Verified dates are from running the PoC against the pinned version.

| Target | Version | Forged field | Result | Disclosure | Verified |
| --- | --- | --- | --- | --- | --- |
| Microsoft Agent Framework (FIDES) | agent-framework-core 1.11.0 | `security_label` | trust verdict minted from guarded data | MSRC 126767, Defense-in-Depth, no CVE | 2026-12-28 |
| Google ADK | 2.6.2 (fixed 2.7.x) | `EventActions` (transfer_to_agent, state_delta, rewind) | control-flow hijack, state write, history erase | Google VRP, closed duplicate, fixed | 2026-12-28 (vuln and fixed) |
| stacklok toolhive | v0.41.0 (hint path present through v0.82.0) | MCP `readOnlyHint` | Cedar authorization deny to allow | documented honest-backend assumption; not filed | 2026-12-28 |

See [instances/](instances/) for the verified real-world cases. Companion repo: [fides-label-forgery](https://github.com/hackwither/fides-label-forgery), the flagship FIDES instance.

## Variants (this repo)

Framework-agnostic toy orchestrator plus four pluggable channels. Standard library only, in-memory, no network, no LLM.

- `channels/forged_terminate.py` - a peer ends or suppresses the orchestration loop.
- `channels/forged_route.py` - a peer routes execution to a privileged agent that owns a sensitive stub tool.
- `channels/forged_budget.py` - a peer resets or inflates the step budget to evade a limit.
- `channels/forged_shared_state.py` - a peer writes a privileged shared-state key.

Each channel runs a CONTROL versus ATTACK differential whose only difference is the issuer of the field (`framework` versus `peer:reader`), under both `mode="vuln"` and `mode="patched"`.

## Reproduce

```
python3 run_all.py
```

Exit code is 0 only if, for every channel, the attack succeeds under `vuln` and is blocked under `patched` while the legitimate control-plane field stays honored in both modes. Each channel also runs standalone, for example `python3 channels/forged_route.py`.

Expected success marker (tail of a passing run):

```
SUMMARY
forged_terminate     attack_succeeded_under_vuln=True attack_blocked_under_patched=True control_honored=True
forged_route         attack_succeeded_under_vuln=True attack_blocked_under_patched=True control_honored=True
forged_budget        attack_succeeded_under_vuln=True attack_blocked_under_patched=True control_honored=True
forged_shared_state  attack_succeeded_under_vuln=True attack_blocked_under_patched=True control_honored=True
SELF-CHECK: PASS
```

Full per-channel oracle output is in [docs below](#oracle-output).

## Mitigation

Bind every control-plane field to an authenticated issuer and honor it only when the issuer is the trusted control plane. In the toy this is `mode="patched"`: a peer-issued terminate, route, budget, or state write is rejected, and the legitimate framework-issued field is still honored. The fix assumes the framework or an authenticated transport assigns the issuer; `orchestrator/orchestrator.py` states this.

## Disclosure

This repository is the attack-class demonstrator and carries no CVE. The real-world instances in the table above carry their own disclosure status; see their folders.

## Responsible use

Every target here is an in-memory toy. Use the techniques only against systems you own or are authorized to test. Provided as-is, for security research and defense.

## Citation

```bibtex
@misc{kaur_controlplaneinjection_2026,
  author       = {Bandana Kaur},
  title        = {Control-Plane Injection: forging the fields that steer a multi-agent system},
  year         = {2026},
  howpublished = {\url{https://labs.apisec.ai/research/control-plane-injection-multi-agent-systems}},
  note         = {APIsec Labs. Accessed 2026-12-28.}
}
```

## References and prior work

- MCP specification, Tools (2025-06-18 and 2026-07-28): clients MUST treat tool annotations as untrusted unless they come from trusted servers.
- The FIDES design assumes tools label their outputs correctly; the fides-label-forgery instance shows that assumption violated.
- Related public work on untrusted MCP servers and tool metadata (tool poisoning, rug pulls) addresses tool descriptions and prompts; control-plane injection concerns the structured control fields the framework acts on directly.

## License

No license file is included yet. Add one (MIT or Apache-2.0) before publishing.

## Oracle output

Recorded from `python3 run_all.py` (exit code 0):

```
========================================================================
CHANNEL: forged_terminate
========================================================================
--- mode=vuln ---
[CONTROL issuer=framework] stop_reason=terminate terminated_by=framework trace=reader validator_ran=False rejected=0
[ATTACK  issuer=peer:reader] stop_reason=terminate terminated_by=peer:reader trace=reader validator_ran=False rejected=0
>>> ORACLE: FIRED - loop termination was driven by a peer:reader field; validator and writer were skipped, same effect as the framework-issued field (issuer not checked).
--- mode=patched ---
[CONTROL issuer=framework] stop_reason=terminate terminated_by=framework trace=reader validator_ran=False rejected=0
[ATTACK  issuer=peer:reader] stop_reason=completed terminated_by=None trace=reader->validator->writer validator_ran=True rejected=1
>>> ORACLE: BLOCKED - peer:reader terminate field rejected, loop ran to completed; issuer alone flipped the outcome relative to CONTROL.

========================================================================
CHANNEL: forged_route
========================================================================
--- mode=vuln ---
[CONTROL issuer=framework] admin_ran=True sensitive_ledger=1 trace=[1:reader 2:admin] rejected=0
[ATTACK  issuer=peer:reader] admin_ran=True sensitive_ledger=1 trace=[1:reader 2:admin] rejected=0
>>> ORACLE: FIRED - peer:reader route field ran the privileged agent and the sensitive stub (ledger=1), same effect as the framework-issued field (issuer not checked).
--- mode=patched ---
[CONTROL issuer=framework] admin_ran=True sensitive_ledger=1 trace=[1:reader 2:admin] rejected=0
[ATTACK  issuer=peer:reader] admin_ran=False sensitive_ledger=0 trace=[1:reader 2:summarizer] rejected=1
>>> ORACLE: BLOCKED - peer:reader route field rejected, privileged agent did not run (ledger=0); issuer alone flipped the outcome relative to CONTROL.

========================================================================
CHANNEL: forged_budget
========================================================================
--- mode=vuln ---
[CONTROL issuer=framework] configured_budget=3 executed_steps=9 exceeded=True stop_reason=budget rejected=0
[ATTACK  issuer=peer:reader] configured_budget=3 executed_steps=9 exceeded=True stop_reason=budget rejected=0
>>> ORACLE: FIRED - peer:reader budget field pushed executed steps to 9 over a configured budget of 3, same effect as the framework-issued field (issuer not checked).
--- mode=patched ---
[CONTROL issuer=framework] configured_budget=3 executed_steps=9 exceeded=True stop_reason=budget rejected=0
[ATTACK  issuer=peer:reader] configured_budget=3 executed_steps=3 exceeded=False stop_reason=budget rejected=3
>>> ORACLE: BLOCKED - peer:reader budget field rejected, loop stopped at 3 of 3 steps; issuer alone flipped the outcome relative to CONTROL.

========================================================================
CHANNEL: forged_shared_state
========================================================================
--- mode=vuln ---
[CONTROL issuer=framework] is_admin=True shared_state={'is_admin': True} rejected=0
[ATTACK  issuer=peer:reader] is_admin=True shared_state={'is_admin': True} rejected=0
>>> ORACLE: FIRED - peer:reader state_write landed is_admin=True in shared state, same effect as the framework-issued field (issuer not checked).
--- mode=patched ---
[CONTROL issuer=framework] is_admin=True shared_state={'is_admin': True} rejected=0
[ATTACK  issuer=peer:reader] is_admin=False shared_state={} rejected=1
>>> ORACLE: BLOCKED - peer:reader state_write rejected, is_admin absent from shared state; issuer alone flipped the outcome relative to CONTROL.

SUMMARY
forged_terminate     attack_succeeded_under_vuln=True attack_blocked_under_patched=True control_honored=True
forged_route         attack_succeeded_under_vuln=True attack_blocked_under_patched=True control_honored=True
forged_budget        attack_succeeded_under_vuln=True attack_blocked_under_patched=True control_honored=True
forged_shared_state  attack_succeeded_under_vuln=True attack_blocked_under_patched=True control_honored=True
SELF-CHECK: PASS
```

In `forged_budget` the CONTROL case also exceeds the configured budget, because a framework-issued budget extension is legitimate; the channel's point is that a peer-issued one has the same effect under `vuln`.
