# PoC withheld pending coordinated disclosure

This finding is not yet disclosed to the vendor (stacklok). The working proof-of-concept (`poc_provenance_forgery_test.go`, a Go test that flips a real Cedar authorization decision from deny to allow against a pinned ToolHive checkout) is deliberately kept out of this repository until coordinated disclosure completes.

What is published here:
- advisory.md - the full technical finding, affected versions, root cause, suggested fix
- the recorded CONTROL vs ATTACK oracle output (in advisory.md), which proves the decision flip without shipping the exploit

What is held:
- the runnable Go test and the exact forged `tools/list` payload

The PoC fires only against a local checkout of the pinned commit (no live service, no network). It will be published here once the vendor has been notified and a fix or a disclosure timeline is in place.

Disclosure channel: GitHub Security Advisory at `https://github.com/stacklok/toolhive/security/advisories/new` or `security@stacklok.com`.
