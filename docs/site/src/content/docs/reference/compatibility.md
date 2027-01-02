---
draft: false
title: Compatibility
description: Which UniFi consoles and versions mcp-unifi has been run on, what only tests cover, and the known limitations.
---

mcp-unifi targets **UniFi OS gateways running UniFi Network 9.x or newer**, with a local API key. That is the target, not a promise for every model. Most bugs in this project came from one console or one firmware returning a different shape, so this page separates what somebody ran on real hardware from what only tests cover.

The evidence is small: one maintainer's gateway and reports from three users. If you run something else, a [compatibility report](https://github.com/pete-builds/mcp-unifi/issues/new/choose) helps the next person, including a report that says "it works".

## Run on real hardware

| Console | Network version | What was checked | Source |
|---|---|---|---|
| UCG-Fiber | 9.x (UniFi OS 5.1.12) | Threat Management, honeypot and Teleport settings | Maintainer, [honeypot.py](https://github.com/pete-builds/mcp-unifi/blob/main/src/mcp_unifi/modules/network/honeypot.py), [teleport.py](https://github.com/pete-builds/mcp-unifi/blob/main/src/mcp_unifi/modules/network/teleport.py) |
| UCG-Fiber | 10.4.57 | Statistics, routes, dynamic DNS, traffic rules, content filters and IPS detections read. IPv6 WAN and LAN written | Maintainer, [Changelog](https://github.com/pete-builds/mcp-unifi/blob/main/CHANGELOG.md) |
| UCG-Fiber | 10.5.67 | The old event and alarm routes are gone (404 and 400). Console health read | Maintainer, [test_system_log.py](https://github.com/pete-builds/mcp-unifi/blob/main/tests/network/test_system_log.py), [console.py](https://github.com/pete-builds/mcp-unifi/blob/main/src/mcp_unifi/modules/network/console.py) |
| UCG-Fiber | 10.6.101 (UniFi OS 5.1.33) | The zone firewall routes answer an empty list on a site with legacy rules | Maintainer, [Changelog](https://github.com/pete-builds/mcp-unifi/blob/main/CHANGELOG.md) |
| UCG-Fiber | 10.6.106 | Integration API routes read. A test network and WLAN created, renamed and deleted | Maintainer, [ADR 0005](https://github.com/pete-builds/mcp-unifi/blob/main/docs/decisions/0005-writes-stay-on-the-private-network-api.md), [ADR 0008](https://github.com/pete-builds/mcp-unifi/blob/main/docs/decisions/0008-network-and-wlan-writes-use-the-integration-api.md) |
| UCG-Fiber | 11.0.99 | Record ids, zones, policies and mDNS settings read. `list_events` | Maintainer, [test_stub_id_shapes.py](https://github.com/pete-builds/mcp-unifi/blob/main/tests/test_stub_id_shapes.py), [test_mdns.py](https://github.com/pete-builds/mcp-unifi/blob/main/tests/network/test_mdns.py), [#219](https://github.com/pete-builds/mcp-unifi/issues/219) |
| UCG-Fiber | 11.1.61 | How a port forward links to its firewall policy (`audit_open_ports`) | Maintainer, [#327](https://github.com/pete-builds/mcp-unifi/issues/327) |
| UDM SE | 10.6.97 (UniFi OS 5.1.31) | Zone firewall audit, 77 policies in 6 zones | A user, [#112](https://github.com/pete-builds/mcp-unifi/issues/112) |
| UDM SE | 11.0.99 | What a client rename in the UniFi app stores | A user, [#219](https://github.com/pete-builds/mcp-unifi/issues/219) |
| UDM SE | 11.1.47 | `update_clients` rename and clear. `update_static_dhcp_lease` | A user, [#219](https://github.com/pete-builds/mcp-unifi/issues/219) |
| UDM SE | 11.2.51 (UniFi OS 6.1.12) | `audit_open_ports` with four port forwards | A user, [#327](https://github.com/pete-builds/mcp-unifi/issues/327) |
| UDM Pro Max (two) | 10.6.101 (UniFi OS 5.1.31) | A day of reads over HTTP. A DHCP reservation created and deleted. Camera list, details and snapshots with `protect_api: integration` | A user, [#124](https://github.com/pete-builds/mcp-unifi/issues/124), [PR #149](https://github.com/pete-builds/mcp-unifi/pull/149) |
| UDM Pro | Not given (reported as "6.0.17") | `list_devices`, `list_clients` and `get_site_health`, from Claude Desktop through `mcp-proxy` | A user, [#226](https://github.com/pete-builds/mcp-unifi/issues/226) |

A row covers the checks it names, on that version. It does not mean every tool was tried there.

## Covered only by tests

Tests use the built-in simulator and mocked HTTP. They catch mistakes in this code. They cannot show that a console accepts a request. These areas have no recorded run on real hardware:

- **Access**, all tools. The maintainer has no Access hardware.
- **Protect writes**, `provision_camera`, and Protect events and recordings.
- **Zone policy writes**: `create_firewall_policy`, `update_firewall_policy`, `delete_firewall_policy`, and the zone policies made by `create_iot_network`, `create_guest_network`, `provision_homelab_service` and `restore_config` ([ADR 0009](https://github.com/pete-builds/mcp-unifi/blob/main/docs/decisions/0009-zone-policy-writes-use-the-integration-api-only.md)).
- **`list_alarms`** on UniFi Network 11.
- **`start_firmware_update`** and **`set_mdns_services`**.
- **`audit_open_ports` with a port forward limited to certain source addresses**, on Network 11.
- **`MCP_UNIFI_APPROVAL=elicit` with a person answering in a real client** ([ADR 0014](https://github.com/pete-builds/mcp-unifi/blob/main/docs/decisions/0014-high-and-critical-changes-are-approved-by-elicitation.md)).

Preview these with `dry_run=True` and check the result in the UniFi app.

## Unknown

No report either way: UDM, UDR, UDW, UCG-Ultra, UCG-Max, UXG models, Cloud Keys, UniFi OS Server, and any console on UniFi Network 9.x other than the maintainer's early runs. They may work. A self-hosted Network application without UniFi OS is not supported: the server calls UniFi OS paths such as `/proxy/network/`.

## Known limitations

- **Private APIs.** Ubiquiti documents only part of its local API. Most writes and many reads use private routes that a firmware update can change. After a console update, test a read before you trust a write.
- **Network 11 has no legacy firewall rules.** `list_firewall_rules` is empty there and that is not an empty firewall. Use `list_firewall_policies`. See [UniFi Network 11](/mcp-unifi/guides/network-11/).
- **Protect on UniFi OS 5.x.** The default Protect API can answer 401 to a valid key. `protect_api: integration` fixes camera reads and snapshots, but that API has no events, recordings or event thumbnails. See [Protect tools](/mcp-unifi/reference/protect/#real-mode-prerequisites).
- **Protect privacy mode and motion sensitivity are unconfirmed.** `set_camera_privacy_mode`, `set_motion_sensitivity` and the same two settings in `provision_camera` have no recorded run on real Protect hardware. The field names they send (`privacyMask.enabled` and `motionSettings.sensitivity`) are not confirmed either. After you use one, check the camera's setting in Protect.
- **Light and screen writes were run on one console.** The LED, Etherlighting and touchscreen tools were run on a UDM-SE (UniFi OS 6.1.13, Network 11.1.65) with a U7 Pro Wall and a USW Pro Max 24 PoE. For `led_mode` in `set_etherlighting`, and `enabled` and `touch` in `set_screen_defaults`, the controller stored the values, but nobody looked at the switch to see the effect. The controller re-provisions a device after each change, and every switch after a change to the screen defaults. After `follow_site=True`, the device record can keep showing the old brightness although its override is off.
- **Stopping the server during a multi-step change can leave it half applied.** The undo runs inside the server, so nothing is rolled back if the server stops first. This covers the `create_iot_network`, `create_guest_network`, `provision_homelab_service`, `provision_camera` and `restore_config` tools. Let a change finish before you restart or upgrade. If one was cut off, check the controller by hand.
- **Edits made at the same moment can be lost.** Several updates read a record, change it and send all of it back, for example traffic rules, firewall groups, content filters, and networks and WLANs through the Integration API. If somebody edits the same record in the UniFi app between the read and the write, their edit can be overwritten. Do not edit the same item in both places at once.
- **Access is read-only.** Door unlocks and credential changes are not available.
- **`get_console_firmware` needs a console login** (`UNIFI_OS_USERNAME` and `UNIFI_OS_PASSWORD`). The API key does not work for it.
- **Backups are partial.** Routes, traffic rules, content filters, dynamic DNS, AP groups and site settings are not included.
- **Not covered:** UniFi Drive, Talk and Connect. [Settings Coverage](/mcp-unifi/reference/coverage/) lists the gaps in the other apps.

## Which version do I have?

Ask your client to call `get_system_info`: `version` is the Network application and `console_display_version` is UniFi OS. You can also read both in the UniFi app. mcp-unifi's own version is in `/health` on HTTP, or the tag you installed.
