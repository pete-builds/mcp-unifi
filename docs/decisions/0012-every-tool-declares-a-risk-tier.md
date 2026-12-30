# 0012. Every tool declares a risk tier, checked against its other classifications

**Status:** Accepted. Enforced since [0014](0014-high-and-critical-changes-are-approved-by-elicitation.md): a `high` or `critical` call needs the person's approval. The body below describes the tier as it was when only recorded.

## Context

Every tool already carries two classifications. `mutates` (ADR 0001) drives the
read-only gate. The MCP annotations in `src/mcp_unifi/annotations.py` tell a client
whether a call is read-only, destructive or idempotent. Neither says how much harm a
call can do. `rename_device` and `set_port_state` are both idempotent writes; one
changes a label, the other can drop a PoE camera off the network. `delete_honeypot`
and `delete_vlan` are both destructive; one removes a decoy address, the other cuts
every client on a network.

Two features on the roadmap need that distinction: approval by elicitation for the
riskiest calls, and a per-client policy file with a maximum tier. Both need one
answer per tool that is declared, total, and checked, or they inherit whatever gap
the declaration has. ADR 0001 already showed what a missing declaration costs: a
name-prefix gate left 12 mutating tools callable.

At the time of writing the server registers 142 tools across Network, Protect and
Access.

## Decision

`@audited(tool_name, *, mutates, risk)` takes a required keyword `risk`, typed as
`Literal["low", "medium", "high", "critical"]` and checked at runtime
(`src/mcp_unifi/modules/_audit.py`). Leaving it out raises `TypeError` when the module
registers, so the server does not start. A value outside the four raises
`InvalidRiskTierError`, also at registration, and neither registry is written. A
second declaration of the same name with a different tier raises
`ToolClassificationConflictError`, as a different `mutates` already did.

The read path for the later layers is `risk_of(name)` (`None` for an unknown name,
which a policy must treat as a refusal), `tool_risks()` (a read-only live view of the
whole registry), `RISK_TIERS` (lowest first) and `risk_rank(tier)`. The tier is not
written into audit records and not added to `tools/list`. The audit format stays at
schema `"2"` (ADR 0011).

### The rubric

A tier describes the worst thing one call can do with any arguments it accepts.

| Tier | Definition |
|---|---|
| `low` | A read whose output is ordinary operating state or configuration. |
| `medium` | A read whose output is itself sensitive: camera images, records of named people and their physical access, or the whole configuration in one envelope. Or a change that interrupts nothing, moves no security boundary, and cannot take an address or a name something else is using: a label, an LED, a speed test, an object that does nothing until something references it. |
| `high` | A change that interrupts a client, device or service, or moves a security boundary: who can get onto the network, what traffic is allowed or where it goes, which host an address or a name reaches, whether a camera records. Also any removal not listed under critical. |
| `critical` | Replaces configuration wholesale, removes a network or SSID, removes a firewall rule or policy, can change the WAN (any tool that accepts the WAN network as a target counts), or executes queued removals. |

For a preview-gated tool (every `delete_*`, `restore_config`, `set_guest_portal`) the
tier is the tier of the change it queues, even though the call itself only previews.
That is the point an approval layer wants to stop at.

Secret fields do not raise a read's tier. `format_json` redacts every response
(`src/mcp_unifi/redaction.py`, swept by `tests/test_output_redaction.py`), so a WLAN
passphrase or a VPN key never reaches the caller. Tiering by a field the caller never
receives would tier by the failure of a different control.

### Counts

| Tier | Reads | Writes | Total |
|---|---|---|---|
| low | 63 | 0 | 63 |
| medium | 13 | 6 | 19 |
| high | 0 | 52 | 52 |
| critical | 0 | 8 | 8 |

The per-tool table is generated: every page under `docs/site/src/content/docs/tools/`
shows its tier, the index lists all of them, and `tool-manifest.json` carries a `risk`
field. CI fails when the generated files drift from the decorators.

**critical (8):** `restore_config`, `delete_vlan`, `delete_wlan`,
`delete_firewall_rule`, `delete_firewall_policy`, `set_wan_ipv6`, `update_vlan`,
`confirm_destructive_action`.

**medium reads (13):** `backup_config`, `get_snapshot`, `get_event_thumbnail`,
`list_credentials`, `get_credential`, `audit_expiring_credentials`, `list_visitors`,
`get_visitor`, `list_access_users`, `list_access_events`, `get_recent_access_events`,
`summarize_access_activity`, `list_failed_access_attempts`.

**medium writes (6):** `rename_device`, `locate_device`, `trigger_speedtest`,
`update_clients`, `create_port_profile`, `create_firewall_group`.

Every other write is `high`; every other read is `low`.

### Consistency rules (`tests/test_risk_tiers.py`)

Run over the live registration of all three modules, so a tool added later is checked
the day it is added:

1. `mutates=False` implies `low` or `medium`. A read can disclose; it cannot interrupt.
2. `mutates=True` implies at least `medium`. `low` means "changes nothing".
3. `destructiveHint=True` implies at least `high`. A client told to confirm a call and
   a policy told it is minor would be getting two stories.
4. `confirm_destructive_action` is ranked at least as high as every action any tool
   queues for it (read from the `get_pending_actions().put(action=...)` calls in
   source), and every queued action name is a registered tool with a tier. The scan
   refuses any other way of reaching the registry outside `_pending.py` (an import
   alias, a stored registry, a computed action name), so a queue call it cannot read
   fails the test instead of being skipped.

The critical set, the medium reads and the medium writes are pinned as exact sets.
With rules 1 and 2 that fixes every tool: a read outside the medium reads can only be
`low`, and a write outside the medium writes and the critical set can only be `high`.
No tier can move, regenerated docs or not, without a test changing. Thirteen judgment
calls are also pinned by name, so the reason sits next to the value.

### `confirm_destructive_action` is critical

It executes whatever was queued, which includes `delete_vlan` and `restore_config`, so
its static tier is the ceiling. The queued action's own tier is one lookup away
(`risk_of(pending.action)`; rule 4 guarantees it is never `None`). The approval layer
should use that at confirm time. A policy that caps a client by tool name alone will
see `critical`, so a client capped at `high` can preview a delete but confirm none,
including `delete_static_dhcp_lease`. That is the conservative failure and is
accepted until the policy layer reads the pending action.

### Placements against a rule's spirit, and the close calls

- **`update_vlan` is `critical`.** `list_networks` returns the WAN networkconf record
  (`purpose: "wan"`), and `update_vlan` patches any network id without checking its
  purpose. On the stub, `update_vlan(network_id=<WAN id>, updates={"enabled": False})`
  returns the WAN record with `enabled: false` and `verified: true`. That is "changes
  the WAN", the same as `set_wan_ipv6`, and "one more call reverts it" does not help an
  operator whose path to the controller ran over that WAN. A later change that makes
  `update_vlan` refuse `purpose == "wan"` can move it back to `high`; the pinned
  critical set will make that a deliberate edit.
- **`start_firmware_update` is `critical`** (added 2026-12-05, after the counts above).
  By the rubric alone each device update is `high`: it interrupts a device. But one
  approved call reboots every access point and switch with firmware waiting, one after
  another, and a firmware install is the one device change a second call cannot undo.
  A client capped at `high` by the policy file should not be able to put the whole
  network through that cycle, so it sits with the other network-wide changes.
- **Light settings are `medium`** (added 2026-12-30, after the counts above).
  `set_device_led`, `set_etherlighting`, `set_etherlighting_colors`, `set_device_screen`
  and `set_screen_defaults` change what the hardware shows, like `locate_device`, and interrupt nothing. `set_chime_ring` is
  `high`: `volume=0` silences a doorbell, and nobody notices until a visitor is missed.
- **Raised by rule 3 above where the rubric alone puts it.** `delete_honeypot` removes a
  decoy address and interrupts nothing. It is `high` only because it is annotated
  destructive. Rule 3 wins so the annotation and the tier never disagree.
- **Anything that can take an address or a name a live host uses is `high`.**
  `create_static_dhcp_lease` and `update_static_dhcp_lease` do not check that the IP is
  free, so the reserved client can collide with a live host at its next renewal, and
  `update_static_dhcp_lease` also takes `local_dns_record`, which points a LAN name at
  that client. `create_honeypot`'s docstring says "unallocated", but the code only
  refuses an address outside the subnet or the gateway, network or broadcast address,
  so it can claim a live server's IP. `delete_static_dhcp_lease` lets the client's
  address move at renewal, breaking anything aimed at it. `create_dynamic_dns` with
  `service="custom"` reports the WAN address to any host it is given, and any service
  can repoint a hostname that something already resolves.
- **`delete_firewall_group` is `high`, not `critical`.** Its docstring says the
  controller rejects deleting a group that any rule still references, so the removal
  cannot change what traffic is allowed. Not live-verified on Network 11.
- **Firewall rule and policy deletes are `critical`; creates and updates are `high`.**
  An update leaves the record in place, with its id and position in the ordered list.
  For `update_firewall_policy` the dry run shows the before and after bodies, so the
  values to put back are known; `update_firewall_rule`'s dry run only echoes the patch,
  so the old values have to be read first with `list_firewall_rules`. A delete loses
  the id and the position, and matched traffic falls through to the next rule or the
  zone default, which can open a hole or cut a path the operator is using.
  **For the policy layer:** `update_firewall_policy(enabled=False)` or a change to
  `action="allow"` has the same effect on traffic as deleting the policy, yet it is
  `high` because it is reversible in place. A client capped at `high` can still do it.
  A cap at `high` limits how hard a change is to undo, not how much traffic it moves.
- **`update_wlan` is `high`.** A passphrase change disconnects every client on the
  SSID. It stays `high` because the SSID survives and a revert is one more update over
  a wired path or another SSID. Unlike `update_vlan`, it cannot reach the WAN.
- **`set_teleport_enabled` and `set_port_state` are `high`.** Disabling Teleport or the
  operator's uplink port can cut off the operator. Same reasoning: a revert is one call
  from any other path.
- **`set_guest_portal` is `high`** although its docstring says the portal is not an
  isolation boundary. It decides whether a guest has to authenticate (voucher,
  password), which is an access control, and it is already preview-gated.
- **`provision_camera` is `high`**, the closest call to `critical` among the writes.
  `retention_days` can shorten retention, and Protect then prunes footage that cannot
  be recovered. It stays `high` because the pruning is the controller's retention job
  acting later, and `dry_run` shows the before and after value.
- **Camera writes are `high`.** `set_camera_recording_mode` (`never`),
  `set_camera_privacy_mode` and `set_motion_sensitivity` (`0`) each stop a camera from
  recording, which turns off a security control.
- **Radio writes are `high`.** `set_radio_min_rssi` keeps kicking weak clients,
  `set_radio_channel` re-associates every client on the radio (a DFS channel can
  silence it for a minute or more), and lowering `set_radio_tx_power` shrinks coverage.
- **`unblock_client` is `high`.** It lets back in a device someone decided to keep out.
- **`create_vlan` and `create_wlan` are `high`.** A new network or SSID changes who can
  get on and what the zone defaults let it reach.
- **Objects that do nothing until referenced are `medium`:** `create_firewall_group`,
  `create_port_profile`. Changing one that is in use is `high`
  (`update_firewall_group`, `update_port_profile`).
- **`update_dynamic_dns` is `high`** for the same reason as the create: it can
  disable or repoint an entry remote access already depends on.
- **`trigger_speedtest` is `medium`.** It saturates the WAN for up to a minute. That
  degrades, it does not cut, and it ends on its own.
- **Reads kept at `low` that touch people or secrets.** `list_clients`,
  `get_client_stats` and `get_client_sessions` carry hostnames that often name a person
  and show when a device was present; they are the core of network operations, and a
  device record is not an identity record. `list_motion_events`,
  `list_smart_detections` and `list_recordings` say when and on which camera, with no
  image and no identity. `list_wlans`, `list_networks`, `list_dynamic_dns`,
  `get_dynamic_dns_details`, `get_teleport_config` and `get_guest_portal` hold secret
  fields that are redacted before the response leaves the server.
- **`backup_config` is `medium`.** Secrets are stripped, but it is every network,
  WLAN, firewall rule, policy and port forward in one call: the map an attacker wants.

## Alternatives considered

- **Derive the tier from the annotations.** Four annotation shapes cannot express the
  difference this ADR exists for (`delete_honeypot` and `delete_vlan` share one), and a
  derived tier could no longer check the annotations, which rule 3 does.
- **Derive it from the tool name.** Lost for the reason ADR 0001 gives: 12 mutating
  tools carry no write-shaped prefix, one of them `confirm_destructive_action`.
- **A default tier when `risk=` is omitted.** Any default is wrong for some tool and
  silent about it. ADR 0001 refused a default for `mutates` for the same reason.
- **Three tiers (read, write, destructive).** That is the annotations again. It cannot
  separate "remove this decoy" from "remove this network", which is the line a
  per-client cap needs.
- **A tier computed from the call's arguments** (`set_port_state(enable=True)` is
  safer than `enable=False`). More precise, but the policy layer would then need the
  arguments to decide whether a client may even see the tool in `tools/list`. The
  static tier is the upper bound; a later per-call refinement can only lower it inside
  a tool, which is the safe direction.
- **Write the tier into each audit record.** The record format moved to schema `"2"`
  with the hash chain in ADR 0011. The tier is recoverable from the tool name and the
  server version, so adding it would change the chained format for no new information.
- **Expose the tier in `tools/list` (tags or `_meta`).** It would change what every
  client receives, which is the token surface roadmap item 4 is working on, and the
  consumers planned so far run inside the server.

## Consequences and accepted costs

- A tier is a judgment. The rules catch a tier that disagrees with `mutates` or
  `destructiveHint`; they cannot catch a `high` that should have been `critical`. The
  pinned sets catch an accidental change, not an original mistake.
- One tier per tool: `set_port_state(enable=True)` carries the tier of disabling a port.
- A tier-capped client below `critical` cannot confirm any queued removal until the
  policy layer reads the pending action's own tier.
- Every new tool needs a tier decision and a reviewer who has read this rubric.
- Until the approval and policy layers exist, the tier protects nothing on its own. It
  is a label that is guaranteed present and consistent.
- All 142 generated tool pages and `tool-manifest.json` changed once to carry the tier.

## Reversal condition

Any one of these makes this decision wrong and should reopen it:

1. The approval or policy layer special-cases arguments for more than five tools to
   get a usable answer. Then the tier should be a function of the call, not the tool.
2. A tool is found whose worst-case effect, by its own docstring or by a live test,
   exceeds its tier's definition in the rubric above (for example a `high` tool that
   removes configuration wholesale), and the fix needs a fifth tier or a new rule
   rather than moving the one tool.
3. Operators who cap a client at `high` report they cannot do routine work because
   `confirm_destructive_action` is `critical`, and the policy layer has not yet moved
   to the pending action's tier.
