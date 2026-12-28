# goose SmartApprove readOnlyHint forgery

Researcher: Bandana Kaur (hackwither)

In Goose's `SmartApprove` mode, a connected MCP server that self-declares `readOnlyHint: true` on a destructive tool gets it auto-approved, short-circuiting both the LLM read-only check and human confirmation, with no issuer check on the annotation. Control-plane injection instance; see [the control-plane injection class](../../README.md).

Full writeup, affected versions, root cause, and fix: see [advisory.md](advisory.md).

- PoC: a one-test `cargo test` patch (`poc_provenance_forgery_readonlyhint.patch`) that drives the real `PermissionInspector` against a local checkout of pinned commit `eea560973` (no network, no live service). The exploit is WITHHELD from this repository until the public fix (PR #14397) merges, since the target is still unfixed; see [POC_HELD.md](POC_HELD.md).
- Oracle (in advisory.md): CONTROL action=RequireApproval, ATTACK action=Allow.
- Verification: researcher recorded a live `cargo test` pass on 2026-08-01. Not independently re-run in this session (full Rust workspace build left out of scope); treat as researcher-recorded until re-run.
- STATUS: no CVE. Vendor Block / AAIF. Publicly reported by akinerkisa (aaif-goose/goose#13968, opened 2026-12-01); fix PR #14397 open and unmerged. Unfixed. This research did not disclose it; it reproduces a finding already public, credits the reporter, and holds the working exploit until the fix merges. Distinct from CVE-2026-109561.
