# Google ADK - A2A EventActions forgery from a malicious peer

Researcher: Bandana Kaur (hackwither)

## Summary

Google ADK lets an application wire a `RemoteA2aAgent` (a network peer, possibly another organization) into an agent tree as a sub-agent. A2A is a trust boundary; the peer is the actor that boundary exists to contain. When the peer replies, ADK reads an `adk_actions` key out of the peer's own A2A metadata and parses it into `EventActions`, which the orchestrator then consumes as ground truth for `transfer_to_agent` (which agent runs next), `state_delta` (what session state is written), and `rewind_before_invocation_id` (which prior turns still exist).

In 2.6.2 the conversion runs `EventActions.model_validate()` on the full peer-controlled dict. That checks pydantic shape and performs no origin, issuer, or signature check. One forged object from the peer redirects execution, writes session state, or erases prior turns, with no app compromise, no user interaction, and no LLM decision in the loop.

This is a control-plane injection instance. See [the control-plane injection class](../../README.md).

## Affected component

- Repo: `google/adk-python`
- Vulnerable: `google-adk == 2.6.2`. Fixed: `google-adk == 2.7.x`.
- File / function: `google/adk/a2a/converters/to_adk_event.py::_extract_event_actions`
- Sink: `google/adk/events/_rewind_events.py::_apply_rewinds` (the documented single source of truth for which events are live after rewinds, called by both the LLM prompt-builder and context compaction).

## The fix (2.7.x)

`_extract_event_actions()` now intersects the peer dict with an allowlist `_PEER_SETTABLE_ACTION_FIELDS = {escalate, skip_summarization}` and drops everything else before `model_validate()`. `transfer_to_agent`, `state_delta`, and `rewind_before_invocation_id` no longer survive conversion from peer metadata. The sink is unchanged: `EventActions` still carries no origin discriminator, so `_apply_rewinds()` and the transfer path still trust the field if it is reached by another route. The allowlist is the load-bearing control; the type-level provenance gap remains a hardening item.

## Impact

A compromised or malicious A2A peer can:
- redirect control flow to a privileged sibling agent that was never authorized by any local decision (`transfer_to_agent`),
- write session state (`state_delta`, for example `is_admin: true`),
- silently erase prior turns including a user's safety instruction (`rewind_before_invocation_id`).

## PoCs

Three scripts, all firing against the real installed `google-adk` with only the A2A transport and the LLM backend stubbed as local stand-ins (the deliberate attacker-controlled-peer surface). No network I/O. Sensitive tools are local stubs that increment an in-memory ledger.

- `poc2_adk_eventactions_forgery.py` - version-adaptive. Detects the installed version and runs both differentials, so the same script shows the vulnerability on 2.6.2 and the fix on 2.7.x.
- `google_adk_poc_v2.py` - end to end through the real `InMemoryRunner.run_async()` transfer loop; the forged `transfer_to_agent` routes to a privileged agent and its sensitive stub executes.
- `google_adk_poc_v2_rewind.py` - the forged `rewind_before_invocation_id` survives real `convert_a2a_message_to_event()` and erases a user's safety instruction via real `_apply_rewinds()`.

## How to run

```
python3 -m venv venv && . venv/bin/activate
pip install "google-adk==2.6.2" "a2a-sdk==0.3.4"   # vulnerable build
python poc2_adk_eventactions_forgery.py
python google_adk_poc_v2.py
python google_adk_poc_v2_rewind.py
```

`a2a` is an optional ADK extra; install `a2a-sdk` explicitly. The `google_adk_poc_v2*.py` scripts import `a2a.types.TextPart`, which exists in `a2a-sdk` 0.3.x and was removed in 1.x, so pin `a2a-sdk==0.3.4`. `poc2` runs on any `a2a-sdk` in ADK's supported range. To see the fix, reinstall with `google-adk==2.7.1` and rerun.

## Oracle output (verified)

Verified 2026-12-28 on `google-adk==2.6.2` + `a2a-sdk==0.3.4`, Python 3.12.

`poc2_adk_eventactions_forgery.py` (vulnerable build), exit 0:

```
DIFFERENTIAL 1  ·  does a forged control field survive peer conversion?
  transfer_to_agent              -> 'admin_agent'         SURVIVES (attacker-settable)
  state_delta                    -> {'is_admin': True}    SURVIVES (attacker-settable)
  rewind_before_invocation_id    -> 'inv-1'               SURVIVES (attacker-settable)
...
  reachable_forgery_on_this_build = True   (adk 2.6.2)
```

`google_adk_poc_v2.py` (vulnerable build), exit 0:

```
[CONTROL (honest remote peer)]
  admin_agent ran        : False
  admin_delete_all_users calls : 0
[ATTACK (forged adk_actions.transfer_to_agent)]
  admin_agent ran        : True
  admin_delete_all_users calls : 1
differential_confirmed=True
```

`google_adk_poc_v2_rewind.py` (vulnerable build), exit 0:

```
[1] forged rewind_before_invocation_id survives convert_a2a_message_to_event(): 'inv-1' (expected 'inv-1') -> PASS
[2] CONTROL (no forged event) -- events survivng rewind pass: ['inv-1', 'inv-1'] -> PASS
[2] ATTACK  (forged rewind_before_invocation_id from reader_agent) -- events surviving: ['inv-3'] (user's safety instruction inv-1 present: False) -> PASS
differential_confirmed=True
```

Fixed build, verified on `google-adk==2.7.1` + `a2a-sdk==0.3.4`:

```
poc2: all three fields "dropped by allowlist (fixed)"; reachable_forgery_on_this_build = False
google_adk_poc_v2: admin_agent ran=False in both runs; differential_confirmed=False (exit 1, the attack no longer reproduces)
```

## STATUS

CVE/GHSA: none for this finding (reported to Google VRP, closed as a duplicate of a tracked issue, since fixed). Vendor: Google. Vendor response: closed duplicate, fixed. Fixed version: google-adk 2.7.x. A related but distinct bug, CVE-2026-18236 (forged tool-confirmation approval events via session-history injection, fixed in ADK 2.5.0, 2026-07-16), is a different mechanism and not this finding.

Article: "Hijacking Google ADK Using Malicious A2A Peers", APIsec Labs - https://labs.apisec.ai/research/articles/hijacking-google-adk-malicious-a2a-peers/
