# Instances: coordinated-disclosure findings

Real-world instances of [control-plane injection](../README.md) in MCP servers and agent-framework tools. Each folder holds a PoC (or a held note where the PoC is withheld pending disclosure), a local canary or toy target it fires against, advisory.md, and a STATUS line.

Researcher: Bandana Kaur (hackwither)

| Folder | Target | PoC | Disclosure |
| --- | --- | --- | --- |
| google-adk-eventactions-forgery | google-adk 2.6.2 (fixed 2.7.x) | published, verified | Google VRP, closed duplicate, fixed. No CVE. |
| toolhive-readonlyhint-forgery | stacklok/toolhive v0.41.0 (hint path present through v0.82.0) | published advisory + reproduced oracle; exploit held | vendor-documented honest-backend assumption (docs/authz.md); suggested fix in advisory.md. |
| goose-readonlyhint-forgery | block/goose v1.45.0 (present through v1.64.0) | advisory + oracle published; exploit held | unfixed. Public issue aaif-goose/goose#13968, fix PR open. Related CVE-2026-109561 is distinct. |

Each target is a local toy, a local canary, or a local checkout of a pinned commit. No PoC here fires against a live service.

Held PoCs: where a finding is not yet disclosed to its vendor, the working exploit is kept out of this repository (see each folder's POC_HELD.md). The advisory and the recorded or reproduced oracle output are published so the finding is citable without releasing a zero-day.

Scope note: these are the findings in the control-plane injection class. Other coordinated-disclosure work by the same researcher (classic web-library CVEs, the agenta SSRF CVE-2026-123786, MCP guardrail/whitelist bypass CVEs) is not in this class and is not collected here.
