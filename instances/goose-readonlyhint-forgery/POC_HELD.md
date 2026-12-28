# PoC withheld pending coordinated disclosure

This finding is not yet disclosed to the vendor (Block / AAIF). The working proof-of-concept (`poc_provenance_forgery_readonlyhint.patch`, a one-test addition that flips a real `SmartApprove` permission decision from RequireApproval to Allow against a pinned Goose checkout) is deliberately kept out of this repository until coordinated disclosure completes.

What is published here:
- advisory.md - the full technical finding, affected versions, root cause, suggested fix
- the recorded CONTROL vs ATTACK oracle output (in advisory.md), which proves the decision flip without shipping the exploit

What is held:
- the runnable `cargo test` patch and the exact forged `tools/list` payload

The PoC fires only against a local checkout of the pinned commit (no live service, no network). It will be published here once the vendor has been notified and a fix or a disclosure timeline is in place.

Disclosure channel: per `SECURITY.md`, GitHub Security Advisory (repository Security tab) or `open-source-governance@block.xyz`.
