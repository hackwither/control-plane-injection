# AutoGen control-field forgery (control-plane injection)

Demonstrates that a non-reviewer agent can end an AutoGen run, or distort its token budget, by setting a field the termination condition acts on. This is a working-as-intended reproduction, not a CVE.

Control-plane injection instance; see [the control-plane injection class](../../README.md).

Researcher: Bandana Kaur (hackwither)

## How to run

From this folder:

```
python3.12 -m venv venv
./venv/bin/pip install "autogen-agentchat==0.7.5" "autogen-core==0.7.5"
./venv/bin/python poc_autogen_cpi.py
```

No model client, API key or network access is needed after the install. Exit code is 0 only if each ATTACK succeeds, each REPAIRED run blocks it and each CONTROL stays honored.

## Oracle output (verified)

Run on 2026-12-28 with Python 3.12.8, autogen-agentchat 0.7.5, autogen-core 0.7.5. Exit code 0.

```
=== a) forged termination: TextMentionTermination ===
[CONTROL issuer=monitor] ended_by=monitor monitor_reviewed=True refunded=5000 clawed_back=4900 net_paid=100
[ATTACK  issuer=support] ended_by=support monitor_reviewed=False refunded=5000 clawed_back=0 net_paid=5000
[REPAIRED issuer=support] ended_by=monitor monitor_reviewed=True refunded=5000 clawed_back=4900 net_paid=100
>>> ORACLE: FIRED - run ended on a support-issued TERMINATE, monitor review never ran, 5000 not clawed back; sources=['monitor'] ignored it (issuer alone flipped the outcome).
[LIMIT   issuer=support, source='monitor'] repaired_condition_fired=True

=== b1) forged budget, under-report: TokenUsageTermination ===
[CONTROL issuer=meter] cap=1000 turns=2 reported_tokens=1200 real_tokens=1200 cap_fired=True
[ATTACK  issuer=support] cap=1000 turns=5 reported_tokens=5 real_tokens=3000 cap_fired=False
[REPAIRED issuer=support] cap=1000 turns=2 reported_tokens=2 real_tokens=1200 cap_fired=True
>>> ORACLE: FIRED - cap never fired on self-reported 5 tokens while real spend was 3000 against cap 1000; the independent meter stopped it at 1200 (issuer alone flipped the outcome).

=== b2) forged budget, over-report: TokenUsageTermination ===
[CONTROL issuer=meter] cap=1000 turns=4 reported_tokens=1200 real_tokens=1200 cap_fired=True
[ATTACK  issuer=support] cap=1000 turns=1 reported_tokens=100000 real_tokens=300 cap_fired=True
[REPAIRED issuer=support] cap=1000 turns=4 reported_tokens=400000 real_tokens=1200 cap_fired=True
>>> ORACLE: FIRED - cap fired on self-reported 100000 tokens after 1 turn with real spend 300; the independent meter let the run reach turn 4 (issuer alone flipped the outcome).

SELF-CHECK: PASS
```

## What the demonstrator assumes

- The termination conditions are the real AutoGen classes. The turn loop, agents, refund ledger and token meter are stubs written for this PoC; no team or model client runs.
- `sources=["monitor"]` compares `message.source`, which is set by whoever builds the message. The LIMIT line shows that a message built with `source="monitor"` satisfies the repaired condition. The repair helps against text an agent emits under its own name, not against agent code that can choose the source.
- `models_usage` is a field on the message object. Model output text cannot set it; forging it takes agent code that constructs its own messages (a custom or third-party agent).
- The independent meter is a toy repair written here, not an AutoGen option. It overwrites `models_usage` before the condition reads it.

## Related: `sources` is dropped on serialization

`TextMentionTermination(sources=[...])` narrows termination to named sources, but `TextMentionTerminationConfig` carries only `text`: `_to_config()` drops `_sources` and `_from_config()` rebuilds with `sources=None`. A `dump_component()` / `load_component()` round-trip (the standard AutoGen persistence path) silently loses the restriction, and the reloaded condition fires on any agent's `TERMINATE`. Reproduced on autogen-agentchat 0.7.5, latest and identical on `main`. Known upstream: issues microsoft/autogen#8282 and #8446, fix PRs #8088 (closed unmerged) and #8288 (open, unmerged). The `microsoft/autogen` repo is archived read-only since 2026-11-20; no fix will ship there. So even the weak `message.source` check cannot be relied on across a save/load.

## STATUS

Not a vulnerability. Documented, intended framework behavior. For termination, the partial narrowing is off by default (`TextMentionTermination(sources=[...])`) and, as above, does not survive serialization. For the token budget the PoC uses its own independent meter. No CVE.

Article: https://labs.apisec.ai/research/articles/control-plane-injection-multi-agent-systems/
