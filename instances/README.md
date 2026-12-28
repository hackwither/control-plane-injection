# Instances: real-world cases

Real-world instances of [control-plane injection](../README.md) in MCP servers and agent frameworks. Two kinds:

- Real-world findings (google-adk, toolhive, goose): each folder holds an advisory.md, a local canary or toy target, a PoC or a held note, and a STATUS line. Disclosure status differs per finding and is stated in each STATUS line: google-adk was reported to Google VRP and fixed; toolhive reproduces ToolHive's own documented annotation-trust model and is not filed as a vulnerability; goose was independently reported in public by a third party (see the goose folder), and the working exploit is held until the fix merges.
- Working-as-intended framework demonstrators (autogen, langgraph): the forgery reproduces in a current, unmodified framework with no bug to file. Each folder holds a runnable PoC against a local toy and a README. No advisory, no CVE, no live service.

Researcher: Bandana Kaur (hackwither)

| Folder | Target | PoC | Disclosure |
| --- | --- | --- | --- |
| google-adk-eventactions-forgery | google-adk 2.6.2 (fixed 2.7.x) | published, verified | Google VRP, closed duplicate, fixed. No CVE. |
| toolhive-readonlyhint-forgery | stacklok/toolhive v0.41.0 (hint path present through v0.82.0) | published advisory + reproduced oracle; runnable test held | not a vulnerability. Reproduces ToolHive's own documented annotation-trust model (Stacklok: "annotations are hints, not contracts ... only as trustworthy as the server providing the annotations"). Not filed. |
| goose-readonlyhint-forgery | block/goose v1.45.0 (present through v1.64.0) | advisory + oracle published; exploit held | unfixed. Publicly reported by akinerkisa (aaif-goose/goose#13968, opened 2026-12-01); fix PR #14397 open, unmerged. Distinct from CVE-2026-109561. |
| autogen-control-field-forgery | autogen-agentchat / autogen-core 0.7.5 | published, verified (local toy) | working as intended. No CVE, no live service. |
| langgraph-control-field-forgery | langgraph 1.2.9 | published, verified (local toy) | working as intended. No CVE, no live service. |

Each target is a local toy, a local canary, or a local checkout of a pinned commit. No PoC here fires against a live service.

Held PoCs: the working exploit is kept out of this repository where releasing it would hand over a ready-made attack on an unfixed target (goose, where the public fix PR has not merged) or a drop-in forgery payload (toolhive); see each folder's POC_HELD.md. The advisory and the recorded or reproduced oracle output are published so the finding is citable without shipping the runnable exploit. Neither held finding was first disclosed by this research: goose is public via a third-party issue, and toolhive reproduces documented behaviour.

Scope note: these are the findings in the control-plane injection class. Other coordinated-disclosure work by the same researcher (classic web-library CVEs, the agenta SSRF CVE-2026-123786, MCP guardrail/whitelist bypass CVEs) is not in this class and is not collected here.
