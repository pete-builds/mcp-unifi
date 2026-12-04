# Architecture Decision Records

Records of decisions already made in this codebase, written so a reader can see
the alternatives that were considered, why the losers lost, and what would change
the answer.

Every record carries a **reversal condition**: the concrete, checkable thing that
would make this decision wrong. A record without one is a rationalisation, so if a
future ADR here lacks one, it is not finished.

Where a decision has a real downside, the record names it under **Consequences and
accepted costs**. A decision with no downside listed has not been examined.

| # | Decision | Status |
|---|---|---|
| [0001](0001-explicit-write-classification.md) | Classify tools as mutating by explicit declaration, not by name prefix | Accepted |
| [0002](0002-shared-substrate-stays-off-pypi.md) | Keep the shared MCP substrate off PyPI | Accepted (fleet-level; this repo is not a consumer) |
| [0003](0003-verify-ssl-defaults-off.md) | `verify_ssl` defaults to `false` | Accepted |
| [0004](0004-confirm-token-is-ceremony-not-consent.md) | The confirm-token handshake is ceremony, not consent | Superseded by 0014; still describes `MCP_UNIFI_APPROVAL=token` |
| [0005](0005-writes-stay-on-the-private-network-api.md) | Writes stay on the private UniFi Network API | Superseded by 0008 for network and WLAN writes; governs every other write |
| [0006](0006-denied-by-is-a-separate-audit-field.md) | `denied_by` is a separate audit field, not a convention on `error` | Accepted |
| [0007](0007-hardening-is-opt-in-unless-the-hole-has-no-legitimate-configuration.md) | Hardening that narrows a working install is opt-in; hardening that closes a hole with no legitimate configuration is mandatory | Accepted |
| [0008](0008-network-and-wlan-writes-use-the-integration-api.md) | Network and WLAN writes use the Integration API where they map onto it | Accepted |
| [0009](0009-zone-policy-writes-use-the-integration-api-only.md) | Zone policy writes use the Integration API only, with no private fallback | Accepted; live test owed |
| [0010](0010-site-diagnosis-is-deterministic-rules-over-existing-reads.md) | Site diagnosis is deterministic rules over existing reads, with stable rule ids | Accepted; several fields not live-verified |
| [0011](0011-audit-records-are-correlated-and-hash-chained.md) | Audit records carry an operation id and form a hash chain | Accepted |
| [0012](0012-every-tool-declares-a-risk-tier.md) | Every tool declares a risk tier, checked against its other classifications | Accepted; recorded, not enforced |
| [0013](0013-controller-text-is-neutralised-at-the-serialiser.md) | Controller text is neutralised at the serialiser, except where it must round-trip | Accepted |
| [0014](0014-high-and-critical-changes-are-approved-by-elicitation.md) | High and critical risk changes are approved by the person, through MCP elicitation | Accepted; interactive client not yet verified |
| [0015](0015-per-client-policy-file.md) | A per-client policy file narrows controllers, risk tier and tools; every field only narrows | Accepted; opt-in, not live-tested |

## Template

New records use the same six sections:

```markdown
# NNNN. Title in the imperative or as a statement of the decision

**Status:** Proposed | Accepted | Superseded by NNNN | Interim, with a stated inadequacy

## Context
What forced a decision. Facts, measurements, constraints.

## Decision
What was chosen, and where it lives in the code.

## Alternatives considered
Each one that was genuinely on the table, and the specific reason it lost.
"It was worse" is not a reason.

## Consequences and accepted costs
What this decision costs. Name the downside plainly.

## Reversal condition
The concrete thing that would make this decision wrong, stated so someone could
check it later without asking the author.
```

## Conventions

- Numbers are sequential and never reused. A superseded record stays in place with
  its status updated, pointing at the record that replaced it.
- Records describe decisions **already made in the code**. They are not proposals.
- Claims are verified against the code at the time of writing. Where something
  could not be verified, the record says so rather than implying a verification
  that did not happen.
