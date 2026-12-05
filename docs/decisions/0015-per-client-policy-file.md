# 0015. A per-client policy file narrows controllers, risk tier and tools; every field only narrows

**Status:** Accepted. Opt-in (`MCP_UNIFI_POLICY_FILE`); not yet run against a live deployment.

## Context

A bearer token's scope is per module (`client_id:token:network|protect`,
`ScopeMiddleware` in `src/mcp_unifi/scoping.py`). The 2026-11-03 security review
found what that leaves open: any token that reaches the Network module reaches every
configured controller by passing `controller=`, and every Network tool, from
`list_clients` to `restore_config`. An operator running one agent for the home
network and another for a lab had no way to keep the first off the lab, or to keep an
automation that only blocks and unblocks clients away from VLAN deletes.

ADR 0012 gave every tool a declared, checked risk tier and said a per-client policy
with a maximum tier would be its first consumer. ADR 0006's amendment moved the
question of a richer `denied_by` to this record.

At the time of writing the server registers 142 tools: 63 low, 19 medium, 52 high,
8 critical. Exactly one, `confirm_destructive_action`, takes no `controller`
argument, and none takes a second controller-like argument (both checked against the
live registration by `tests/test_policy.py`).

## Decision

`MCP_UNIFI_POLICY_FILE` names a YAML file. Unset, nothing is installed and the server
behaves exactly as before (ADR 0007: it narrows a working install, so it is opt-in).
Set, `install_policy_middleware` (`src/mcp_unifi/policy.py`) loads it when the server
is built and adds `PolicyMiddleware` between scope and the read-only write gate.

```yaml
default:                 # optional: any client without an entry of its own
  max_risk: low
clients:                 # optional: keyed by client id, never by token
  n8n:
    controllers: [home]
    max_risk: high
    allow: [list_clients, block_client, unblock_client]
    deny: [restart_device]
```

### Every field only narrows

Each field is a restriction on one axis, and a missing field places no restriction on
that axis. Nothing in the file can widen what a client could do without the file, so
any one line read alone is true of the result: `max_risk: high` means no critical
call, whatever `allow` says. A call passes only if every rule passes. They are checked
in this order, and the audit record names the first that fails:

| Rule id | Refuses when |
|---|---|
| `no_entry` | The caller has no entry and there is no `default`, or the caller has no identity on a transport that authenticates every request. |
| `unknown_tool` | The name is not a registered tool with a declared tier (`risk_of` is `None`). |
| `deny` | The tool is on `deny`. Deny wins over allow. |
| `max_risk` | The tool's tier ranks above `max_risk` (`risk_rank`). |
| `allow` | `allow` is present and the tool is not on it. |
| `controllers` | `controllers` is present and the call's target is not on it. |

**`deny` blocks a tool, not every route to the same effect.** `restore_config` can
delete networks and WLANs, and composites such as `create_guest_network` create a
WLAN, so denying `delete_wlan` or `create_wlan` alone leaves those routes open. Pair
`deny` with a `max_risk` (or use `allow`) when the goal is an effect rather than one
tool.

**A tool above `max_risk` is refused even when it is on `allow`.** Letting `allow`
lift the ceiling would make `max_risk` a default rather than a limit, and the one
field an operator reads to answer "can this client delete a VLAN" would stop
answering it. An operator who wants one critical tool for a client sets
`max_risk: critical` and an `allow` list; the two together say exactly that.

### The controller check uses the resolved target

The target is the `controller` argument, or the tool's own default (read from its
input schema; every tool defaults to `"default"`) when the argument is left out. It
is resolved with `ControllerRegistry.resolve_name`, the function the tool body uses,
so `default` becomes the literal `default` controller, `MCP_UNIFI_DEFAULT_CONTROLLER`,
or the only controller, in the dispatcher's order. The resolved name is what is
checked. A call that names no controller is checked against the controller it will
reach, not the word `default`. A target that does not resolve (an unknown name, or
the alias with several controllers and no default) is refused when the entry
restricts controllers: the policy cannot show it is allowed.

A tool with no `controller` argument cannot be checked this way. Such a tool is
refused, and hidden, for any entry with a `controllers` list, with one exemption:
`confirm_destructive_action` (`CONTROLLER_FROM_PREVIEW`). It is covered by three
facts together. Its token only comes from a preview tool, and that call's
`controller` passed this check. `PendingActionsRegistry.claim` gives a token only to
the client that requested it. The policy is read once at startup and cannot change
under a pending token. A test pins the set of tools without a `controller` argument
to exactly this exemption, so the next such tool is refused to restricted clients
until someone decides otherwise.

### Which entry applies

The caller's `client_id` (the one `ScopeMiddleware` uses) selects its entry under
`clients`; a client with no entry gets `default`; with no `default` it is refused
everything, including an empty `tools/list`. Failing closed is the only reading that
cannot be turned into a widening by a typo: if a missing entry meant "unrestricted",
misspelling `n8n` would lift every limit written for it.

Two cases have no client id. On stdio and on HTTP with authentication off the server
authenticates nobody, so every caller gets `default` (and `mcp-unifi-replay`, which
builds a stdio server, gets it too). On HTTP with tokens configured, a call without
an identity cannot happen through the transport, so it is an anomaly and is refused
even when `default` exists, as scope refuses it.

When the server authenticates clients, every `clients` key must be a configured
client id or startup fails. Otherwise a typo would quietly send that client to
`default`, which may be wider than its own entry. Without authentication the entries
can never match; startup logs a warning and continues.

A key that is a position-assigned client id also fails startup. A bare token in
`MCP_UNIFI_AUTH_TOKENS` is named `client-<index>` after its place in the list, so
adding, removing or reordering a token gives the same token a different id. An entry
keyed on `client-0` would then apply to whichever token is first that day, with no
error: a strict entry could move off the client it was written for and onto another.
Name the token (`name:token`, or `MCP_UNIFI_CLIENT_ID` for a token file) and key the
entry by that name. A client the operator named `client-0` themselves is fine: the
name is fixed. Bare tokens still work and still get the `default` entry.

### Startup refusals name a location, never a value

A file that is missing, unreadable, empty, not YAML, not the right shape, repeats a
key, names an unknown field, a tool this server does not register, a controller that
is not configured, a tier outside the four, or (with authentication) an unknown
client id, refuses startup with `PolicyFileError`, a `ConfigurationError`. The
message names `MCP_UNIFI_POLICY_FILE`, the path and the position ("clients entry 2:
allow item 3 is not a tool this server registers"), and no value from the file. The
YAML parser's message is dropped as it is for the controllers file, because it quotes
the line. Every exception the parse can raise is turned into that location-only
error, not only PyYAML's own `YAMLError`: the reader rejects a control character
while the loader is being built, and SafeLoader's tag constructors raise a plain
`ValueError` (which quotes the value: `max_risk: !!int <secret>`) or
`AttributeError`. The error is raised outside the handler, so it carries no
`__cause__` or `__context__` for a traceback to print. More than one YAML document
in the file is refused, as are tags only an unsafe loader would build
(`!!python/...`). A `clients` key that is not a configured client id is referred to by
position only: the likeliest wrong key is a pasted bearer token. Repeated keys are
refused because PyYAML would keep the last one silently, letting a second `n8n:`
replace a stricter first.

### Refusals

The caller gets the scope refusal's envelope and wording, `Tool 'x' is not available
to this client.`, so it cannot map its own policy by probing (ADR 0006). A
controller refusal adds "on that controller", which tells the caller only what it
sent. `tools/list` hides every tool the entry refuses without arguments, so list and
call agree; a listed tool is callable on at least one allowed controller.

The audit record carries `denied_by: "policy"` (`DENIED_BY_POLICY`, beside the other
values in `scoping.py`) and an `error` of the form

```
[entry=clients.n8n rule=max_risk] Refused by the per-client policy file
(MCP_UNIFI_POLICY_FILE): the tool's risk tier is high, above the entry's max_risk of
medium. Tool 'create_wlan' is not available to this client. No call was made to the
controller.
```

The bracket comes first because everything after it can carry the tool name, which
the caller chooses. A call to a tool named `x' [entry=clients.admin rule=allow] '`
would otherwise put a forged bracket ahead of the real one. The entry label is
percent-encoded (RFC 3986) outside letters, digits and `-._~()`: a client id is
whatever precedes the `:` in `MCP_UNIFI_AUTH_TOKENS`, so it can hold `]`, and
`clients.ops]lab` would otherwise end the bracket early. Ordinary ids are unchanged.
Read it anchored at the start:

```bash
jq -r 'select(.denied_by == "policy")
  | .error | capture("^\\[entry=(?<entry>[^\\]]*) rule=(?<rule>[a-z_]+)\\]")
  | "\(.entry) \(.rule)"' audit.jsonl
```

When a caller has no entry, `rule=no_entry` and the reason says which case it was: no
matching entry and no `default`, or no client identity on a transport that
authenticates every request (where `default` is deliberately not applied).

### Order

Scope, then policy, then read-only (and the approval gate of roadmap item 6 after
those). Each gate that refuses returns without calling the next, so a call is
recorded once, by the gate that refused it. Scope runs first because it is the
coarser control on the same identity; read-only runs after because it is a property
of the server, and a refusal there should mean "the client was allowed this, the
server posture was not".

## Alternatives considered

**Split `denied_by` into a structure now** (`{control, entry, rule}`), as ADR 0006's
reversal condition proposes for a third control. Rejected for this change. It changes
the audit envelope that ADR 0011 hash-chains and versions as schema `"2"`, and it
would collide with roadmap item 6, which is adding a `denied_by` value in parallel.
The flat string still answers the question ADR 0006 cares about, which control and
so which configuration to change: `policy` means the policy file. The entry and rule
open `error` in a bracketed `key=value` form with pinned rule ids (a test fails if
one is renamed), so `jq` can extract them with a fixed pattern anchored at the start
rather than a regex over prose. That is weaker than a field, and is recorded as a cost below.

**`allow` lifts `max_risk`.** Rejected above: the ceiling would stop being one.

**A client with no entry is unrestricted.** Rejected: a typo becomes a widening.

**Per-token rules inline in `MCP_UNIFI_AUTH_TOKENS`.** Rejected. The CSV grammar is
already three fields with `:` and `|` reserved; tool lists and tiers do not fit it,
and the variable holds secrets, so every edit to a rule would be an edit next to a
token.

**Validate names against every tool any module declares, not the ones registered.**
Rejected because the full set is not known without registering all three modules.
The cost: a policy that names a Protect tool fails startup on a server without
Protect enabled. The message says to check `MCP_UNIFI_MODULES_ENABLED`.

**Read the pending action's tier at confirm time**, so a client capped at `high` can
confirm a `high` delete (`delete_static_dhcp_lease`). Rejected for now. It would make
one tool's verdict depend on an argument's server-side state, so `tools/list` could
no longer agree with every call for that tool, and roadmap item 6 is designed to read
the pending action at exactly that point. ADR 0012 accepted the conservative failure
until a policy layer reads the pending action; this record keeps it.

## Consequences and accepted costs

- A client capped below `critical` can preview any delete its other rules permit but
  confirm none, because `confirm_destructive_action` is critical. This is ADR 0012's
  accepted conservative failure, unchanged.
- The rule that fired is in `error`, not a field. A consumer aggregating refusals by
  rule depends on the bracket format; the rule ids are pinned, the surrounding words
  are not.
- The policy file is read once. Changing it needs a restart, and the transitive
  argument for `confirm_destructive_action` depends on that: a reload feature must
  either drop pending tokens or check the queued action's controller at confirm.
- An entry with no fields (`n8n: {}`) is unrestricted. That is deliberate (it is how
  one client is exempted from a strict `default`) and documented, but it reads like
  an empty rule.
- Every call pays one dictionary lookup and, for a restricted entry, one controller
  resolution. Not measured; it is the same work the tool body does next.
- The client-facing message is as unhelpful as scope's. An operator debugging a
  legitimately restricted client has to read the audit log.

## Reversal condition

Move the entry and rule out of `error` into structured audit fields, with an audit
schema bump, when any consumer (an alert, a dashboard, the replay tool) has to parse
them, or when roadmap item 6 lands and `denied_by` carries five values. At that point
the flat string has stopped carrying enough to answer "why" (ADR 0006).

Revisit "every field only narrows" if an operator needs a client that may call one
tool above its cap; measure that by a request for it, and answer it with a second
entry shape rather than by letting `allow` lift `max_risk`.

Revisit the `confirm_destructive_action` exemption the day the policy can change
without a restart, or a token can be claimed by a client other than its issuer.
