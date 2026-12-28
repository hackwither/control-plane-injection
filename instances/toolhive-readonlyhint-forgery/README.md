# toolhive readOnlyHint forgery

Researcher: Bandana Kaur (hackwither)

A malicious upstream MCP server self-declares `readOnlyHint: true` on a destructive tool in its `tools/list` response. ToolHive's Cedar authorizer reads that annotation from the server and treats it as an authoritative resource attribute, with no issuer check, flipping the authorization decision from deny to allow. Control-plane injection instance; see [the control-plane injection class](../../README.md).

Full writeup, affected versions, root cause, and fix: see [advisory.md](advisory.md).

- PoC: a Go test (`poc_provenance_forgery_test.go`) that drives the real production functions against a local checkout of pinned commit `d72230424` (no network, no live service). The exploit code is WITHHELD from this repository pending coordinated disclosure; see [POC_HELD.md](POC_HELD.md).
- How to reproduce: in a checkout of the pinned commit, place the test at `pkg/authz/poc_provenance_forgery_test.go`, then `go test ./pkg/authz/ -run TestPoC_ProvenanceForgery_ReadOnlyHint -v`.
- Oracle (in advisory.md): CONTROL authorized=false, ATTACK authorized=true. Independently reproduced 2026-12-28.
- STATUS: no CVE. Vendor stacklok. Not yet disclosed. Unfixed. This is the live disclosure candidate.
