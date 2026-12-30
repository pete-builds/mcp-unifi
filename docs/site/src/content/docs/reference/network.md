---
draft: false
title: Network Tools
description: Reference for the Network module tool surface.
---

The Network module is loaded by default (`MCP_UNIFI_MODULES_ENABLED=network`). The [Tool Manifest](/mcp-unifi/tools/) lists every tool with its risk tier, and each tool has a page with its parameters and an example. Both are generated from the code. This page holds what those pages do not: how answers are shaped, how `diagnose_site` decides, and worked examples.

Every tool except `confirm_destructive_action` accepts an optional `controller: str = "default"` parameter that names the UniFi controller to use. Every tool that changes configuration also accepts `dry_run`; set it to `True` to get the predicted change without writing. `restore_config` and `set_mdns_services` preview by default. `trigger_speedtest` has no preview.

## Renaming clients

`update_clients` takes a list of `{mac, name, note}` items. A field left out (or sent as `null`) is kept, `""` clears it, and only fields that differ are sent, as a partial `PUT /rest/user/{_id}`. The controller's `noted` flag is updated alongside when it has to change. Each MAC gets its own `status` (`updated`, `unchanged`, `not_found` or `failed`), and one failure does not stop the rest. Renaming and clearing were confirmed by a user on a UDM SE with Network 11.1.47 ([#219](https://github.com/pete-builds/mcp-unifi/issues/219)).

```python
update_clients(updates=[{"mac": "aa:bb:cc:00:00:02", "name": "Pete's iPhone"}, {"mac": "aa:bb:cc:00:00:04", "note": ""}], dry_run=True)
```

## Diagnose

`diagnose_site` is the first call for "is my network healthy?". It makes five reads (`list_devices`, `get_site_health`, `list_clients`, `list_alarms`, `list_threat_detections`), runs fixed rules over them, and returns findings. There is no AI inside it: the same controller state always gives the same answer, byte for byte, and the agent calling it does the reasoning. The design and its trade-offs are in [ADR 0010](https://github.com/pete-builds/mcp-unifi/blob/main/docs/decisions/0010-site-diagnosis-is-deterministic-rules-over-existing-reads.md).

**How to read the answer.**

- `verdict` is `critical` when any finding is critical; `unknown` when a rule that can find a critical problem (`device.offline`, `wan.down`, `health.subsystem_not_ok`) could not run over everything it needs; `degraded` when there is a warning; otherwise `healthy`. Info findings never change it.
- A diagnosis is never `healthy` when any of the five reads failed, one of the two IPS routes behind `list_threat_detections` failed, or any rule raised: what would have been `healthy` is `unknown`. The one exception is a route this firmware does not have (the client raises `UniFiUnsupportedError`, which `list_alarms` and `list_threat_detections` can): those rules are listed under `not_evaluated` as "not supported on this controller", the check carries `unsupported: true`, and the site can still be `healthy`.
- A read that says it was cut short (more IPS detections or alarm entries than were returned, an IPS route capped at the scan limit, or a window not read to the end) is listed as a `partial` gap with the counts, and its findings say the counts are lower bounds. A failed IPS route is not "cut short": the IPS envelope cannot say whether it was missing on this firmware or broken, so it blocks `healthy`.
- Rows a read returns that are not objects are skipped and counted (`skipped_rows` in `checks`), and every rule reading that source lists a `partial` gap; for devices and site health that means `unknown`, never `healthy`.
- An adopted device left unplugged keeps the site `critical` (`device.offline`) until it is reconnected or forgotten in the controller.
- Each finding keeps `observed` (values read from the controller, each with the tool it came from) apart from `inferred` (the rule's conclusion). `next` names tools to call with their arguments, always including the `controller` the diagnosis ran on.
- `not_evaluated` lists every rule that did not run (`scope: "rule"`) or ran over only some devices or subsystems (`scope: "partial"`), with the reason. `rules_evaluated` lists the rest. A failed read is never read as a clean one: it appears in `checks` with its error, and the top-level `next` points at `get_console_health`.
- Every string that comes from the controller (device names, models and types, firmware versions, alarm keys, IPS actions and categories) is treated as untrusted: it appears only in `subject` and `observed`, with control characters stripped and capped at 80 characters, never in `summary`, `inferred`, `limitations` or `not_evaluated`. A rule that raises is reported by its exception class only.
- At most 10 findings per rule; any more are counted in `truncated`. `thresholds` echoes every threshold used. They are this project's conservative defaults, not Ubiquiti guidance.

**Rules.** The ids are stable and safe to grade against.

| Rule id | Severity | Reads | Fires when |
|---|---|---|---|
| `device.offline` | critical | `list_devices` | An adopted device reports `state` 0 (disconnected). |
| `device.not_connected` | warning | `list_devices` | An adopted device reports any `state` other than 0 or 1 (upgrading, provisioning, heartbeat missed...). |
| `device.high_cpu` | warning | `list_devices` | A connected device's `system-stats.cpu` is above 90. |
| `device.high_memory` | warning | `list_devices` | A connected device's `system-stats.mem` is above 90. |
| `device.upgradable` | info | `list_devices` | The controller flags a device `upgradable`. Not evaluated when no record carries the flag. |
| `wan.down` | critical | `get_site_health` | The `wan` subsystem status is `error`. |
| `health.subsystem_not_ok` | critical, warning or info | `get_site_health` | A `wan`, `www`, `lan` or `wlan` status is not `ok`: `error` is critical, `warning` is a warning, anything else is info. `vpn` is not evaluated, because a site with no VPN reports it as `warning`. |
| `wifi.weak_signal_clients` | warning | `list_clients` | An AP has 3 or more wireless clients below -75 dBm. |
| `alarms.active` | warning | `list_alarms` | The critical log holds entries from the last 24 hours, one finding per alarm key. |
| `threats.detected` | warning or info | `list_threat_detections` | Threat Management recorded detections in the last 24 hours. Blocked ones are info; the rest are a warning. |

**Worked example.** The stub site with its access point disconnected (seed alarms and IPS rows cleared), `thresholds` omitted:

```json
{
  "diagnosis": "site",
  "controller": "default",
  "stub_mode": true,
  "verdict": "critical",
  "summary": "1 critical and 0 warning finding(s). 3 rule(s) not fully evaluated.",
  "findings": [
    {
      "id": "device.offline",
      "severity": "critical",
      "subject": { "type": "device", "mac": "f4:e2:c6:00:00:02", "name": "U7 Pro - Living Room", "device_type": "uap" },
      "observed": [{ "fact": "state=0", "source": "list_devices" }],
      "inferred": "The controller reports this adopted device as disconnected.",
      "confidence": "high",
      "limitations": [],
      "next": [
        { "tool": "get_device_stats", "args": { "controller": "default", "mac": "f4:e2:c6:00:00:02" } },
        { "tool": "list_events", "args": { "controller": "default", "hours": 24 } }
      ]
    }
  ],
  "truncated": {},
  "not_evaluated": [
    { "rule": "device.high_cpu", "scope": "partial", "reason": "1 of 2 connected devices report no system-stats cpu" },
    { "rule": "device.high_memory", "scope": "partial", "reason": "1 of 2 connected devices report no system-stats mem" },
    { "rule": "device.upgradable", "scope": "rule", "reason": "no device record carries an upgradable flag" }
  ],
  "rules_evaluated": ["alarms.active", "device.high_cpu", "device.high_memory", "device.not_connected", "device.offline", "health.subsystem_not_ok", "threats.detected", "wan.down", "wifi.weak_signal_clients"],
  "checks": [
    { "source": "list_devices", "ok": true, "records": 3 },
    { "source": "get_site_health", "ok": true, "records": 5 },
    { "source": "list_clients", "ok": true, "records": 4 },
    { "source": "list_alarms", "ok": true, "records": 0 },
    { "source": "list_threat_detections", "ok": true, "records": 0 }
  ],
  "next": []
}
```

Read it as: one access point is down, which is why the verdict is `critical`; the agent's next calls are `get_device_stats` for that MAC and `list_events` for when it dropped. The switch reports no CPU or memory figures and no device carries an upgrade flag, so those checks say so instead of passing silently.

## Composites (with rollback)

`create_iot_network`, `create_guest_network` and `provision_homelab_service` chain several writes into one call. If a step fails, the tool tries to undo the steps before it, and the answer lists each one and whether the undo worked. If a step's outcome is unknown (a timeout after the request was sent), nothing is undone, because undoing the steps around it could leave a change behind that nobody listed. Both shapes are below.

On a Zone-Based Firewall site the isolation step creates a zone policy instead of a legacy firewall rule.

## Drift, backup, restore

`audit_network_drift` compares the controller with a YAML spec. Anything it cannot compare is listed in `not_compared`, and `in_sync` is `true` only when that list is empty too. `backup_config` and `restore_config` are described in the [Backup and Restore guide](/mcp-unifi/guides/backup-restore/).

## Response shapes

A tool returns JSON text. Clients that support structured content get the same data there.

**Success:** the record or list itself, with no wrapper. For example `list_networks` returns a list of networks.

**Dry run:** `dry_run: true` and what would change. The other keys depend on the tool.

**Failure:** an `error` message, and the MCP result has `isError: true`. A failure does not always mean that nothing changed. Read the message: it says if something was created, was left behind, or may have been applied. Check the controller before you retry.

```json
{ "error": "UniFi connection failed: timed out", "stub_mode": false }
```

**Composite failure, rolled back:**

```json
{
  "error": "create_iot_network failed at firewall_rule: ...",
  "stub_mode": false,
  "partial": { "network": { "_id": "..." }, "wlan": { "_id": "..." }, "firewall_rule": null },
  "rolled_back": [{ "wlan": "...", "deleted": true }, { "network": "...", "deleted": true }],
  "rollback_complete": true
}
```

`rollback_complete: false` means something was left on the controller. When the outcome of a step is unknown, `outcome_unknown` names the step and `rolled_back` is empty: check the controller before you retry.

## Common scenarios

**Block a guest device by MAC.**

```jsonc
// Tool: block_client
{ "mac": "aa:bb:cc:dd:ee:ff", "controller": "default", "dry_run": false }
```

**Create an IoT network in one call: VLAN, SSID and a rule that blocks it from the main LAN.**

```jsonc
// Tool: create_iot_network
{
  "name": "iot",
  "vlan_id": 40,
  "subnet": "10.0.40.0/24",
  "passphrase": "rotate-me",
  "isolate": true,
  "main_lan_subnet": "192.168.1.0/24",
  "dry_run": true
}
```

Run it with `dry_run=true` first to inspect the predicted change set. Re-run with `dry_run=false` to apply. Set `main_lan_subnet` to your own main LAN.

**Snapshot the controller before a risky change, then audit drift.**

```jsonc
// 1. Take a backup (secrets stripped)
{ "tool": "backup_config", "args": { "controller": "default" } }

// 2. Audit drift against a declared YAML spec
{ "tool": "audit_network_drift", "args": { "spec_yaml": "networks:\n  - name: IoT\n    vlan: 30\n" } }
```

**Pin a homelab service: static lease + LAN-local accept rule + (optional) port forward.**

```jsonc
// Tool: provision_homelab_service
{
  "name": "nas",
  "mac": "11:22:33:44:55:66",
  "ip": "192.168.1.40",
  "network_id": "<_id from list_networks>",
  "ports": [445, 5000],
  "wan_expose": false,
  "dry_run": true
}
```

## Choosing Etherlighting colors

Port LEDs do not look like the same hex code on a screen. These are observations from photos of one rack (USW Pro HD 24 PoE and USW Pro Max 24 PoE, brightness 100), not measurements:

- **Start from the speeds in use.** `list_devices` with `compact=false` shows each port's `speed`. A palette that looks varied as a list can still light most of the rack in one color.
- **Saturated colors look best.** Keep at least one of red, green and blue at `00`.
- **Blue in a green reads as mint.** `#00ff50` looked close to the cyan `#00d0ff`; `#30ff00` looked green.
- **Red and orange look alike.** `#ff0000`, `#ff7a00` and `#ffa000` were hard to tell apart.
- **Pink and violet look alike.** So did `#ff0090` and `#a000ff`.
- **Colors are site-wide**, so every Etherlighting switch shares them. `behavior` and `brightness` are per switch.

A bright set to start from:

```text
set_etherlighting_colors(speed={"FE": "#ff0090", "GbE": "#30ff00", "2.5GbE": "#0080ff", "10GbE": "#ffe000"})
```

Check the result on the switch: the API confirms the stored value, not how it looks.

## Notes

- **Stub mode**: every tool answers from an in-memory simulator. Creates, updates and deletes last until the process stops. The simulator does not prove that a real console accepts the same request.
- **WLAN passphrases** come back as `[REDACTED]` in every answer, stub mode included, and as `***` in the audit log.
