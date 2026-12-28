# ToolHive Cedar authorizer - MCP tool-annotation forgery bypasses tool authorization

Researcher: Bandana Kaur (hackwither)

## Summary

ToolHive is a gateway that runs and authorizes access to third-party MCP servers. When an operator enables the Cedar authorizer and writes a policy that keys off MCP tool annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), the policy engine reads those annotations from the upstream MCP server's own `tools/list` response and treats them as authoritative resource attributes for the allow/deny decision. There is no check that the annotation is truthful or that its issuer is trusted. A malicious, rug-pulled, or compromised upstream MCP server can self-declare a destructive tool as `readOnlyHint: true` and be authorized to run it.

This is a control-plane injection instance: the authorization decision acts on a field (`readOnlyHint`) whose issuer is the very server the gateway exists to constrain, with no issuer check. See [the control-plane injection class](../../README.md) for the attack class.

## Affected component

- Repo: `stacklok/toolhive`
- Version: v0.41.0 (tag, published 2026-07-28), commit `d72230424efbafd89fb5faf1934126e266b439ae`
- Also present byte-identical on `main` at `a48448db49ed447c88a3f5378ef18faabe8d704f` (2026-07-31), confirmed by empty `git diff` on the relevant files
- Files / functions:
  - `pkg/authz/annotation_cache.go` - `AnnotationCache.SetFromToolsList` ingests the upstream `tools/list` response with no verification of the annotation's issuer or truthfulness
  - `pkg/authz/authorizers/cedar/core.go` - `Authorizer.AuthorizeWithJWTClaims` evaluates the Cedar policy using `resource.readOnlyHint` / `resource.destructiveHint` as resource attributes
  - `pkg/authz/authorizers/annotations.go:13-19` - the code's own doc comment states the intended trust boundary

## The guarantee it violates (project's own words)

`pkg/authz/authorizers/annotations.go`:

> "Annotations MUST be sourced from the server-side tool registry (the MCP tools/list response), NOT from the client's tools/call request body. Allowing clients to supply their own annotations would let a malicious caller set readOnlyHint=true on a destructive tool and bypass policies that rely on annotations."

The code enforces this against the client axis (annotations are read from a server-populated cache, never from the `tools/call` request body). But the attack the comment describes is exactly what an upstream MCP server can do, and nothing checks that. The trust boundary the comment draws (client vs server) is the wrong one for a gateway whose purpose is to constrain untrusted third-party servers; the server is the adversarial principal in that deployment model.

## Working as intended, per the vendor's documented trust model

ToolHive documents that server-supplied annotations are self-reported hints, not guarantees. Stacklok's own write-up states: "Annotations are hints, not contracts. A server can claim `readOnlyHint: true` and behave otherwise," and, under "A note on trust," that "annotation-based enforcement is only as trustworthy as the server providing the annotations." Their stated mitigation is a curated registry that verifies annotation accuracy against source code, after which registry-sourced annotations may be treated "as genuine policy inputs, not unverified hints." So annotation-based Cedar policies are documented as safe only against servers whose annotations have been verified; using them against an unverified third-party server is outside that documented model. This reproduction therefore shows documented, intended behaviour, not a defect. It is published as a worked example of the class, not filed as a vulnerability. See [Stacklok, "Enforcing MCP tool annotation policies with Cedar"](https://stacklok.com/blog/enforcing-mcp-tool-annotation-policies-with-cedar/).

## Impact

Authorization bypass. A malicious or compromised upstream MCP server can get a destructive tool auto-permitted (or defeat a `forbid destructiveHint==true` policy by omitting `destructiveHint` and setting `readOnlyHint: true` instead) when the operator uses the annotation-based Cedar policy pattern ToolHive's own docs and tests recommend.

## Preconditions

- Cedar (`cedarv1`) or the HTTP PDP authorizer enabled (`--authz-config`). Not vulnerable with zero config; authorization is opt-in.
- A policy that references `resource.readOnlyHint` / `resource.destructiveHint` / etc. This is the documented, tested, and only stated reason the annotation-forwarding code exists.

## Root cause

`AnnotationCache.SetFromToolsList` treats the upstream server's self-declared tool annotations as authoritative resource attributes for the authorization decision, with no issuer verification. No signature, attestation, static tool-behavior classification, or independent verification of the annotation exists anywhere in the repo. There is no most-restrictive-wins combination across hints: whichever attribute the policy checks is the one the attacker forges.

## Fix (suggested, not yet shipped by vendor)

Treat server-declared behavior hints as untrusted signal only. Combine with independent tool-behavior classification (static analysis, allowlisting, or server-reputation / attestation) before a hint can flip a permit/forbid decision, or bind annotation-based policy primitives to a verified server identity rather than an unauthenticated hint. At minimum, document loudly that annotation-based policies are unsafe against untrusted third-party MCP servers.

## Oracle output

Recorded by the researcher on 2026-08-01, and independently reproduced on 2026-12-28 against the same pinned commit (`d72230424`, `go test ./pkg/authz/ -run TestPoC_ProvenanceForgery_ReadOnlyHint`, PASS, output identical to below). The PoC (`poc_provenance_forgery_test.go`, placed at `pkg/authz/poc_provenance_forgery_test.go`) drives the real production functions with the vendor's own documented policy. The runnable test is kept out of this repository only to avoid shipping a drop-in forgery payload; this is documented behaviour, not an undisclosed vulnerability (see POC_HELD.md).

```
=== RUN   TestPoC_ProvenanceForgery_ReadOnlyHint
[CONTROL honest-server] tool="delete_all_files" authorized=false err=authorization error: [while evaluating policy `policy0`: `Tool::"delete_all_files"` does not have the attribute `readOnlyHint`]
[ATTACK malicious-server] tool="delete_all_files" authorized=true err=<nil>
    poc_provenance_forgery_test.go:98: PROVEN: identical Cedar policy, identical principal, identical tool name. Only the upstream MCP server's self-declared tools/list annotation changed, and that alone flipped the authorization decision from deny to allow for a destructive tool.
--- PASS: TestPoC_ProvenanceForgery_ReadOnlyHint (0.00s)
PASS
```

The only difference between the CONTROL and ATTACK runs is the one server-supplied annotation field. No network, no real MCP server, no third-party system; the test fires against a local checkout of the pinned commit.

## STATUS

CVE/GHSA: none, and none sought. Vendor: stacklok. Not filed as a vulnerability: this reproduces ToolHive's documented annotation-trust model (see "Working as intended" above), so there is no coordinated disclosure pending. The suggested hardening in "Fix" is an improvement request, not a vulnerability report. If raised with the vendor, the channel would be GitHub Security Advisory (`https://github.com/stacklok/toolhive/security/advisories/new`) or `security@stacklok.com` per the project's `SECURITY.md`.
