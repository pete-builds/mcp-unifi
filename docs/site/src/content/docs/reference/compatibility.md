---
draft: false
title: Compatibility
description: Which UniFi consoles and versions mcp-unifi has been run on, what only tests cover, and the known limitations.
---

mcp-unifi targets **UniFi OS gateways running UniFi Network 9.x or newer**, with a local API key. That is the target, not a promise for every model. Most bugs in this project came from one console or one firmware returning a different shape, so this page separates what somebody ran on real hardware from what only tests cover.

The evidence is small: one maintainer's gateway and reports from three users. If you run something else, a [compatibility report](https://github.com/pete-builds/mcp-unifi/issues/new/choose) helps the next person, including a report that says "it works".

## Run on real hardware

| Console | UniFi OS and Network | What was run | By |
|---|---|---|---|
| UCG-Fiber | Network 10.4.57 to 11.1.61 | The maintainer's own gateway. Reads across the Network module. Network and WLAN writes through the Integration API (10.6.106, [ADR 0008](https://github.com/pete-builds/mcp-unifi/blob/main/docs/decisions/0008-network-and-wlan-writes-use-the-integration-api.md)). IPv6 WAN and LAN writes (10.4.57). `list_events` (11.0.99). `audit_open_ports` (11.1.61). | Maintainer |
| UDM SE | OS 5.1.31 / Network 10.6.97; Network 11.0.99 and 11.1.47; OS 6.1.12 / Network 11.2.51 | Firewall policy and zone records used to fix the audit (10.6.97). `update_clients` rename and clear, `update_static_dhcp_lease` (11.1.47). `audit_open_ports` with four port forwards (11.2.51). | A user, [#112](https://github.com/pete-builds/mcp-unifi/issues/112), [#219](https://github.com/pete-builds/mcp-unifi/issues/219), [#327](https://github.com/pete-builds/mcp-unifi/issues/327) |
| UDM Pro Max (two) | OS 5.1.31 / Network 10.6.101 | One day of reads and a write session, multi-controller over HTTP. Creating and deleting a DHCP reservation. Camera list, camera details and snapshots with `protect_api: integration`. | A user, [#124](https://github.com/pete-builds/mcp-unifi/issues/124), [PR #149](https://github.com/pete-builds/mcp-unifi/pull/149) |
| UDM Pro | Reported as 6.0.17 | `list_devices`, `list_clients` and `get_site_health`, from Claude Desktop through `mcp-proxy`. | A user, [#226](https://github.com/pete-builds/mcp-unifi/issues/226) |

A row covers the calls it names, on that version. It does not mean every tool was tried there.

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
- **Access is read-only.** Door unlocks and credential changes are not available.
- **`get_console_firmware` needs a console login** (`UNIFI_OS_USERNAME` and `UNIFI_OS_PASSWORD`). The API key does not work for it.
- **Backups are partial.** Routes, traffic rules, content filters, dynamic DNS, AP groups and site settings are not included.
- **Not covered:** UniFi Drive, Talk and Connect.

## Which version do I have?

Ask your client to call `get_system_info`: `version` is the Network application and `console_display_version` is UniFi OS. You can also read both in the UniFi app. mcp-unifi's own version is in `/health` on HTTP, or the tag you installed.
