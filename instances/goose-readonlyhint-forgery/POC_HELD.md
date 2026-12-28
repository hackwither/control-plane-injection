# PoC withheld until the fix merges

This finding is already public: akinerkisa reported it in aaif-goose/goose#13968 (2026-12-01) and opened fix PR #14397, which is not yet merged. The working proof-of-concept (`poc_provenance_forgery_readonlyhint.patch`, a one-test addition that flips a real `SmartApprove` permission decision from RequireApproval to Allow against a pinned Goose checkout) is deliberately kept out of this repository because the target is still unfixed, so publishing it would hand over a ready-made attack. It is not withheld for disclosure reasons; the issue is public.

What is published here:
- advisory.md - the full technical finding, affected versions, root cause, suggested fix
- the recorded CONTROL vs ATTACK oracle output (in advisory.md), which proves the decision flip without shipping the exploit

What is held:
- the runnable `cargo test` patch and the exact forged `tools/list` payload

The PoC fires only against a local checkout of the pinned commit (no live service, no network). It will be published here once fix PR #14397 (or an equivalent fix) merges.

Public issue: aaif-goose/goose#13968. Vendor contact if needed: per `SECURITY.md`, GitHub Security Advisory (repository Security tab) or `open-source-governance@block.xyz`.
