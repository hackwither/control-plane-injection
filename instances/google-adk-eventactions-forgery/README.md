# google-adk EventActions forgery

Researcher: Bandana Kaur (hackwither)

A malicious A2A peer forges `EventActions` (`transfer_to_agent`, `state_delta`, `rewind_before_invocation_id`) through ADK's metadata conversion, which runs `model_validate()` with no issuer check. Control-plane injection instance; see [the control-plane injection class](../../README.md).

Full writeup, run instructions, and verified oracle output: see [advisory.md](advisory.md).

- PoCs: `poc2_adk_eventactions_forgery.py` (version-adaptive), `google_adk_poc_v2.py` (end-to-end runner), `google_adk_poc_v2_rewind.py` (history erasure). Local target: in-memory stub tools and a stubbed A2A transport; no network.
- Verified 2026-12-28 on google-adk 2.6.2 (vulnerable) and 2.7.1 (fixed), a2a-sdk 0.3.4.
- STATUS: reported to Google VRP, closed as duplicate of a tracked issue, fixed in google-adk 2.7.x. No CVE for this finding.
- Article: https://labs.apisec.ai/research/articles/hijacking-google-adk-malicious-a2a-peers/
