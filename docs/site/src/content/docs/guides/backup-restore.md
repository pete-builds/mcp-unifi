---
title: Backup and Restore
description: What backup_config captures and exactly how restore_config plans, orders, applies and rolls back a restore.
---

`backup_config` and `restore_config` move controller configuration through one
versioned JSON envelope. The tool descriptions an agent sees carry the safety
facts; this page is the full reference for the plan a restore builds.

## What a backup holds

`backup_config` is read-only. The envelope (`schema: "1"`) holds:

- networks and VLANs, firewall groups, WLANs, legacy firewall rules, port
  profiles, static DHCP reservations and port forwards
- `firewall_policies`: every Zone-Based Firewall policy an operator created.
  Controller-managed policies, including port-forward mirrors, are left out.
  Zones and networks are named rather than referenced by id, and runtime
  counters such as `hits` are dropped.
- `firewall_zones`: the zones those policies use, by name, with the networks in
  each and a count of members it could not name.

A site on legacy rulesets gets two empty zone sections.

Not captured, and listed in the envelope's `not_included` field so a backup is
never mistaken for a whole-site snapshot: static routes, traffic rules and
routes, content filters, dynamic DNS, AP groups and site settings. Transient
state (clients, devices, statistics) is excluded by design.

### Secrets

Every sensitive field on a WLAN or network record is replaced with the sentinel
`<redacted-on-backup>`: WLAN `x_passphrase` and the network VPN keys
(`x_ipsec_pre_shared_key`, `x_private_key`, `x_preshared_key`, RADIUS
`x_secret`). The envelope sets `secrets_stripped: true`.

On restore, every WLAN or network still carrying a sentinel in any field is
written with `enabled=False`, whatever the envelope's `secrets_stripped` flag
says, so a known-string SSID is never broadcast and a VPN tunnel is never
stood up on a public pre-shared key. Reset each secret and re-enable by hand.

## How a restore runs

`dry_run` defaults to `true`: the call returns the plan (`would_apply`), writes
nothing and mints no token. With `dry_run=false`, the default approval mode
(`MCP_UNIFI_APPROVAL=token`) returns a preview with a one-time token and writes
nothing until `confirm_destructive_action(token)`. In `MCP_UNIFI_APPROVAL=elicit`
mode the server shows the person the plan through the MCP client and applies it
in the same call once they approve; any other answer writes nothing.

An envelope with `schema` other than `"1"` is an error and nothing is done. An
envelope taken from a different controller restores with a warning.

### Matching

Records are matched by `name` (case-insensitive, trimmed), except DHCP leases
(by `mac`) and port forwards (by `name`, falling back to `fwd` plus
`fwd_port`). A name held more than once on either side, while the other side
also holds it, cannot be matched record to record: the plan carries a `blocked`
action for it and nothing under that name is created or deleted.

### Order

1. **Deletes** of records the backup does not hold, for each type the envelope
   has a section for: firewall rules, port forwards, WLANs, DHCP leases, port
   profiles, networks. A record the controller marks `attr_no_delete` (the WAN
   network, for one) is a `skip`. Extra firewall groups are never deleted, since
   zone policies and other objects outside the backup can reference them.
2. **Creates** in the reverse order: networks, firewall groups, port profiles,
   DHCP leases, WLANs, port forwards, firewall rules, then zone policies last.

Records are matched by identity only, so a record on the site whose name the
backup also holds is left as it is, drifted fields included: a restore does not
put back a changed subnet, VLAN or passphrase. Zone policies are the one
exception, updated in place (see below). A type the envelope has no section
for is left alone.

### References

A recreated network or firewall group gets a new id, so every restored record
that points at one (WLAN, lease, port profile, firewall rule) is rewritten to
the id the target has after the restore. A reference the plan cannot resolve
(the target is not in the backup, has no name, or shares its name) turns that
record's create into a `blocked` action.

On UniFi Network 11 a network's `_id` is a UUID and its old ObjectId is kept as
`legacy_id`; a lease written before the migration stores that legacy id as its
`network_id`. Either form resolves to the same network and is rewritten to the
target's `_id`. `legacy_id` and `external_id` are assigned by the controller and
never sent. What a Network 11 controller stores for a lease written with the
network's UUID (kept, converted to the legacy id, or refused) has not been
verified live. That includes a restore onto the same controller of a lease the
backup holds by legacy id: it is written back with the UUID, not the legacy id
it had.

### Zone-Based Firewall policies

- Matched by name plus source and destination zone, since names repeat across
  zone pairs.
- A missing policy is created and a changed one updated through the Integration
  API, with zones and networks mapped by name to this site's ids. An update puts
  every field back to the backup's value, clearing a description,
  connection-state filter or IPsec filter the backup's policy does not have.
- Controller-managed policies are never created, changed or deleted. Zones are
  never written. A policy on the site but not in the backup is reported, never
  deleted. A backup with no `firewall_policies` section leaves every policy as
  it is.
- `blocked`, not written: a policy pointing at a zone or network this site
  lacks; one the Integration API body cannot express exactly (a schedule, an
  IPsec or group match); one whose site copy runs on a schedule; a name plus
  zone pair the backup holds more than once; a policy naming a network that is
  not in that zone here.
- Zone-wide policies (a side that matches every network in a zone, with no
  network or address list) are backed up but never restored: restore cannot
  prove a zone matched by name holds the same networks here. Each is `blocked`
  with a pointer to `create_firewall_policy`.
- When the restore runs, each policy it updates is re-read first; one that
  changed since the preview is refused, counted in the summary and named in a
  warning.
- Restore does not reorder policies. The plan warns when it creates or updates
  in a zone pair that holds other user policies, and when matched policies sit
  in a different order than in the backup, since the first match wins.

On a site running the Zone-Based Firewall, legacy `firewall_rules` in the
backup are not replayed. They appear in the plan as `skip` actions with a
warning.

### Not restored

Routes, traffic rules, content filters, dynamic DNS, AP groups and site
settings are not in a backup and are left as they are. The plan lists them
under `not_restored`.

## Rollback

If any step fails, every create the restore made is deleted in reverse order,
updated zone policies are put back, and the response carries `partial` and
`rolled_back`. Deletes that already ran are **not** undone: no copy was kept.
The response names them; re-run with `dry_run=true` to see the remaining gap.

A write whose outcome is unknown (a timeout or dropped connection after the
request was sent) stops the restore with nothing rolled back, because undoing
the rest around a write that may have landed could leave it on its own. The
response names that step in `outcome_unknown` and gives each earlier action's
result in `partial`. Check the named record with the matching list tool before
running the restore again.
