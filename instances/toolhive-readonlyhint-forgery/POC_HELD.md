# Runnable test withheld (not a disclosure matter)

This is not an undisclosed vulnerability: it reproduces ToolHive's documented annotation-trust model (see advisory.md, "Working as intended"), so there is no coordinated disclosure pending. The working test (`poc_provenance_forgery_test.go`, a Go test that flips a real Cedar authorization decision from deny to allow against a pinned ToolHive checkout) is kept out of this repository only to avoid shipping a drop-in forged `tools/list` payload.

What is published here:
- advisory.md - the full technical finding, affected versions, root cause, suggested fix
- the recorded CONTROL vs ATTACK oracle output (in advisory.md), which proves the decision flip without shipping the exploit

What is held:
- the runnable Go test and the exact forged `tools/list` payload

The test fires only against a local checkout of the pinned commit (no live service, no network).

Reference: ToolHive's documented trust model is described at `https://stacklok.com/blog/enforcing-mcp-tool-annotation-policies-with-cedar/`.
