# Roadmap

Last updated 2026-12-08, against main at `f9d2ddf` (v0.35.0).

## Next: v0.36.0, a hardening release

No new tools. Three fixes, each shipped with a test that would have caught it.

### 1. Bound audit writes (#292)

A sink write that never returns holds the lock in `AuditLog.emit` (`src/mcp_unifi/audit.py`), so every audited call waits behind it. Normal use never sees this. An audit file on storage that hangs (an NFS mount, a full disk that blocks) stalls the whole server.

The hard part: a timed-out write cannot simply be cancelled, because an in-flight `to_thread` append that lands late puts the record out of chain order (reproduced during the #284 review). The fix has to keep chain order and still let other calls proceed or fail clearly.

Done when: a test with a sink that never returns shows later audited calls finishing or failing within a bound, and the chain still verifies.

### 2. Isolate the private FastMCP imports

`src/mcp_unifi/approval.py` imports `_strict_input_validation` and `_validate_input` from `fastmcp.tools.function_tool`. FastMCP is pinned to `==4.2.6`, so production cannot break. The risk is a future version bump PR that fails in a confusing place.

Move both imports into one small compatibility module, and add a test that names them, so a bump that removes or renames them fails with a clear message.

Done when: no module other than the compatibility module imports a private FastMCP name, and the test fails if either function is missing.

### 3. Verify TLS by default on the legacy configuration

With `UNIFI_VERIFY_SSL` unset, the legacy single-controller setup resolves to verification off unless `UNIFI_API_KEY_FILE` or a pinned certificate is set (ADR 0007). The multi-controller path is already fail-closed.

Two steps:

- v0.36.0: log a startup warning when a controller runs with verification off because of the default rather than an explicit choice, and say what changes next.
- A later minor release: flip the default to on, with a changelog note covering self-signed controllers (set `UNIFI_PINNED_CERT`, or set `UNIFI_VERIFY_SSL=false` explicitly).

Done when: the warning ships with a test, and the flip has a target release and its own changelog entry.

## Not planned

These came up in an outside review (2026-12-08) and are deliberately not on the roadmap:

- Complexity and duplication tooling (Radon, Vulture, jscpd, Import Linter), mutation testing, and a per-release quality scorecard. The workspace keep-or-delete decision on the copied-helper check is due 2027-01-08. Add more machinery only after a real defect it would have caught.
- A hardware compatibility matrix for consoles we do not own (UDM Pro, SE, Pro Max). Fixture-based compatibility can follow #240 if users contribute fixtures.

## Still open from earlier reviews

The remaining items in #292 (approval recorder retries, re-arm after cancel, restore plans over the elicitation size limit, raw ids in non-preview update prompts) stay tracked there and are not blockers for v0.36.0.
