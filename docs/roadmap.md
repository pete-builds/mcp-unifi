# Roadmap

Last updated 2026-12-08, against main at `f9d2ddf` (v0.35.0 plus CI and dependency commits).

## Next: v0.36.0, a hardening release

No new tools. Two fixes, each shipped with a test that would have caught it.

### 1. Bound audit writes (#292)

A sink write that never returns holds the lock in `AuditLog.emit` (`src/mcp_unifi/audit.py`), so every audited call waits behind it. Normal use never sees this. An audit file on storage that hangs (such as a stuck NFS mount) stalls the whole server.

The hard part: a timed-out write cannot simply be cancelled, because an in-flight `to_thread` append that lands late puts the record out of chain order (reproduced during the #284 review). The fix has to keep chain order and still let other calls proceed or fail clearly.

Done when: a test with a sink that never returns shows later audited calls finishing or failing within a bound, and the chain still verifies.

### 2. Isolate the private FastMCP imports

`src/mcp_unifi/approval.py` imports `_strict_input_validation` and `_validate_input` from `fastmcp.tools.function_tool`. FastMCP is pinned to `==4.2.6`, so production cannot break. The risk is a future version bump PR that fails in a confusing place.

Move both imports into one small compatibility module, and add a test that names them, so a bump that removes or renames them fails with a clear message. `src/mcp_unifi/dispatcher.py` also reads `_local_provider._components` to tag tools at registration; it moves too.

Done when: no module other than the compatibility module imports a private FastMCP name, and the test fails if either function is missing.

## At 1.0: verify TLS by default

Every controller, legacy or YAML, resolves `verify_ssl` to off when it is unset, unless `api_key_file` or `pinned_cert` is set (`ControllerConfig._resolve_secret_files` in `src/mcp_unifi/config.py`). ADR 0003 made off the default. ADR 0007 sets the path to change it: opt in, then warn, then flip only when a major version is cut.

The opt-in (`pinned_cert`, `verify_ssl: true`) and the warning (`log_legacy_shape_warnings` logs on every boot) already ship. Nothing is left to do in 0.x. When 1.0 is cut, flip the default to on, with a changelog note for self-signed controllers: pin the certificate with `UNIFI_PINNED_CERT`, or set `verify_ssl: false` explicitly.

## Not planned

These came up in an outside review (2026-12-08) and are deliberately not on the roadmap:

- Complexity and duplication tooling (Radon, Vulture, jscpd, Import Linter), mutation testing, and a per-release quality scorecard. The workspace keep-or-delete decision on the copied-helper check is due 2027-01-08. Add more machinery only after a real defect it would have caught.
- A hardware compatibility matrix for consoles we do not own (UDM Pro, SE, Pro Max). If users contribute sanitized response fixtures, they can sit beside the settings coverage map proposed in #240.

## Still open from earlier reviews

The other open items in #292, including the approval recorder retries, re-arm after cancel, restore plans over the elicitation size limit, raw ids in non-preview update prompts, stay tracked there and are not blockers for v0.36.0.
