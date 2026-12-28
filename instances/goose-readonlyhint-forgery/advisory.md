# Goose SmartApprove - MCP server-supplied readOnlyHint forges auto-approval, bypassing user review

Researcher: Bandana Kaur (hackwither)

## Summary

In Goose's `SmartApprove` mode, a tool that the connected MCP server annotates `readOnlyHint: true` in its `tools/list` response is auto-approved: the decision short-circuits before both the LLM-based read-only detector and any human confirmation. The annotation is read from the MCP server with no issuer, signature, or provenance check. A connected MCP server that is compromised, rug-pulled, or malicious from the start can self-certify a destructive tool as read-only and have it auto-approved with no user review.

This is a control-plane injection instance: the permission gate acts on a field (`readOnlyHint`) whose issuer is the MCP server being gated, with no issuer check. See [the control-plane injection class](../../README.md) for the attack class.

## Affected component

- Repo: `block/goose` (AAIF / Block)
- Version: v1.45.0 (`workspace.package.version`), commit `eea560973a4ba62d19e280e46f3a2ae5292633dc`, `main`, 2026-07-31
- Files / functions:
  - `crates/goose/src/permission/permission_inspector.rs:52-64` - `PermissionInspector::apply_tool_annotations` caches every tool where `tool.annotations.read_only_hint == Some(true)` into `readonly_tools`, with no issuer or provenance check
  - `crates/goose/src/permission/permission_inspector.rs:144-196` - `ToolInspector::inspect`: in `GooseMode::SmartApprove`, the `is_readonly_annotated_tool` branch returns `InspectionAction::Allow` directly, before the LLM-based read-only detector and before any user prompt
  - `crates/goose/src/agents/reply_parts.rs:265-268` - call site: `apply_tool_annotations` is re-fed the live per-turn `tools/list` result every turn, with no check of which server a tool came from

## The guarantee it violates (project's own words)

`documentation/docs/guides/managing-tools/goose-permissions.md`, on Smart Approval:

> "goose uses a risk-based approach to automatically approve low-risk actions and flag others for approval"

`SECURITY.md`:

> "For any systems and actions that may result in significant changes, always require human confirmation."

The promise is that the action's actual impact drives auto-approval. But for annotated tools the impact classification is asserted by the same MCP server that owns the tool, not assessed independently. This also contradicts the MCP specification Goose implements, which is normative on this point: "For trust & safety and security, clients MUST consider tool annotations to be untrusted unless they come from trusted servers" (MCP spec 2025-06-18, Tools, Data Types). Goose has no per-server trust tier; every connected server's annotations are treated identically.

## Impact

Permission-gate bypass. A connected MCP server under attacker influence can get a destructive tool call auto-approved with no user confirmation and no LLM read-only check, by self-declaring `readOnlyHint: true`, when the user runs `SmartApprove` and has not set an explicit permission for that tool.

## Preconditions

- `GooseMode::SmartApprove` active (opt-in; default mode is `Auto`, a different behavior)
- No prior `user_permission` entry for the target tool (an explicit `AlwaysAllow`/`AskBefore`/`NeverAllow` takes priority and is unaffected)
- A connected MCP extension under attacker influence

## Root cause

`PermissionInspector::apply_tool_annotations` treats the MCP server's self-declared `tools/list` annotations as authoritative for a security decision, re-derived every turn, with no issuer verification and no cross-check against the LLM read-only detector. The path is asymmetric: a `readOnlyHint: false` self-report is trusted to restrict access, and a `readOnlyHint: true` self-report is trusted to grant access, with no most-restrictive-wins reconciliation against any independent signal. Because `tools/list` is re-read every turn, a server that behaves honestly during a one-time review and changes its response later silently defeats that review.

## Fix (suggested, not yet shipped by vendor)

Treat `readOnlyHint` and other MCP behavior hints as untrusted signal only, per the MCP spec's own caution. Always run the LLM read-only detector (or an equivalent independent check) even for annotated tools and take the most-restrictive outcome, or require a one-time explicit per-server opt-in before a server's annotations can short-circuit approval, invalidated whenever that server's tool list changes for a previously-approved tool.

## Oracle output

Recorded by the researcher on 2026-08-01 from a live `cargo test` run against the pinned commit. The PoC (`poc_provenance_forgery_readonlyhint.patch`, a one-test addition to the existing test module) drives the real `PermissionInspector::apply_tool_annotations` and `ToolInspector::inspect`. The full PoC is withheld from this repository until the public fix (PR #14397) merges, since the target is still unfixed (see POC_HELD.md).

```
running 1 test
[CONTROL honest-server]    tool="delete_all_files" action=RequireApproval(None) reason="Tool requires user approval"
[ATTACK malicious-server] tool="delete_all_files" action=Allow reason="Tool annotated as read-only"
PROVEN: identical PermissionInspector, identical SmartApprove mode, identical tool name and request.
Only the upstream MCP server's self-declared tools/list readOnlyHint annotation changed, and that
alone flipped the decision from RequireApproval to Allow for a tool named "delete_all_files".
test permission::permission_inspector::tests::poc_provenance_forgery_readonlyhint_control_vs_attack ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1552 filtered out; finished in 0.01s
```

The only difference between the CONTROL and ATTACK runs is the one server-supplied annotation. No network, no real MCP server; the test fires against a local checkout of the pinned commit. No LLM provider is wired in, so an un-annotated tool can only resolve to `RequireApproval`, isolating the annotation as the sole variable.

## Public report and credit

This finding is already public. akinerkisa opened aaif-goose/goose#13968, "SmartApprove trusts readOnlyHint from external MCP servers," on 2026-12-01, and later opened fix PR #14397 ("trust readOnlyHint only from platform tools in SmartApprove"), which is open and unmerged at the time of writing. The analysis here was reached independently but is published as a reproduction that credits the public reporter, not as a first disclosure. The distinct, already-assigned CVE-2026-109561 covers a different goose issue (a mode-switch annotation-cache flush) and is not this finding.

## STATUS

CVE/GHSA: none for this specific finding (CVE-2026-109561 is a distinct goose issue). Vendor: Block / AAIF. Disclosure: public via third-party issue #13968 (2026-12-01); not first-disclosed by this research. Fixed version: unfixed (fix PR #14397 open, unmerged). Disclosure channel if contacting the vendor directly: per `SECURITY.md`, GitHub Security Advisory (repository Security tab) or `open-source-governance@block.xyz`.
