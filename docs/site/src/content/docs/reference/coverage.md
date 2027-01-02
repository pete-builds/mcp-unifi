---
draft: false
title: Settings Coverage
description: Which UniFi settings this server can read and change, area by area, with the tool for each and the gaps marked.
---

This page lists settings in the UniFi apps, area by area. For each one it names the tool that reads it and the tool that changes it, or says that there is none. Use it to see a gap before you meet it in the middle of a job.

## How to read the tables

- **A tool name** means that the tool has an argument or a documented field for the setting. The names in brackets are those arguments or fields. Each tool has its own page in the [Tool Manifest](/mcp-unifi/tools/).
- **Not covered** means that no tool is built for it. Use the UniFi app.
- **Not verified** means: we do not know if you can read it here. The value may be in the full record, but nobody has checked. Look in the UniFi app.

On a phone, swipe a table sideways to see all its columns.

A tool name is not proof that the tool ran on a real console. [Compatibility](/mcp-unifi/reference/compatibility/) lists what did.

Some update tools take an open `updates` object and pass on fields that their description does not name. This page counts such a field as not covered. The exception is a field of `update_vlan` or `update_wlan` that the code translates by name for UniFi's official API: `dhcpd_enabled`, `dhcpd_leasetime`, `internet_access_enabled` and `network_isolation_enabled` on a network, and `networkconf_id` on an SSID. Those count as covered.

`list_devices` and `list_clients` give a short record by default. For settings such as the ports of a switch, pass `compact=False`. `list_clients` and `get_client_stats` show connected clients only. `list_dhcp_leases` shows every client with a fixed IP address, connected or not.

## Where the list comes from

The settings come from two places, both read on 2027-01-01:

- **Ubiquiti's help pages.** Each area links the ones used. The help site refuses automated readers, so nobody opened the pages for this list. The names come from search engine extracts, and each link is an address and a title that the search showed. A name or a menu can differ in your version.
- **Field names in this repository**: tool arguments, and the records the simulator returns. Where only a field name is known, the row shows that field name.

The list is not complete. A setting that is missing here is not known to be covered.

## What is checked

A test compares this page with the code. It fails when a tool is added, renamed or removed, when a tool that changes something gains or loses an argument or a documented field, and when `get_guest_portal` or `get_threat_management` returns other fields than the ones named here.

These things are not checked:

- what any other reading tool returns, and what arguments a reading tool takes
- an argument that only picks a record, such as an ID or a MAC address
- a change in what an argument does while its name stays the same
- the list of settings itself. If one is missing or wrong, please [open an issue](https://github.com/pete-builds/mcp-unifi/issues/new/choose).

## Networks

Help pages: [Virtual networks](https://help.ui.com/hc/en-us/articles/9761080275607-Creating-Virtual-Networks-VLANs), [Isolation](https://help.ui.com/hc/en-us/articles/18965560820247-Implementing-Network-and-Client-Isolation-in-UniFi), [IPv6](https://help.ui.com/hc/en-us/articles/36378535649687-Configuring-IPv6-in-UniFi), [Broadcast traffic](https://help.ui.com/hc/en-us/articles/27384925962647-Managing-Broadcast-Traffic-with-UniFi).

| Setting | Read | Change |
|---|---|---|
| Add or remove a network | `list_networks` | `create_vlan`, `delete_vlan` |
| Name | `list_networks`, `get_network_details` | `create_vlan` (`name`), `update_vlan` (`name`) |
| On or off | `list_networks` | `update_vlan` (`enabled`) |
| VLAN ID | `list_networks` | `create_vlan` (`vlan_id`), `update_vlan` (`vlan`) |
| Gateway address and subnet | `list_networks` | `create_vlan` (`subnet`), `update_vlan` (`ip_subnet`) |
| Normal or guest network | `list_networks` | `create_vlan` (`purpose`), `update_vlan` (`purpose`) |
| Network isolation | `get_network_details` | `update_vlan` (`network_isolation_enabled`) |
| Internet access | `get_network_details` | `update_vlan` (`internet_access_enabled`) |
| IPv6 type | `list_networks` | `set_lan_ipv6` (`interface_type`) |
| IPv6 prefix ID | `get_network_details` | `set_lan_ipv6` (`prefix_id`) |
| IPv6 router advertisements | `list_networks` | `set_lan_ipv6` (`ra_enabled`) |
| IPv6 address assignment | `list_networks` | `set_lan_ipv6` (`address_assignment`) |
| Device isolation (ACL) | Not verified | Not covered |
| IGMP snooping and querier | Not covered | Not covered |

## DHCP and DNS

Help pages: [DHCP server](https://help.ui.com/hc/en-us/articles/360012097513-UniFi-DHCP-Server), [DNS records](https://help.ui.com/hc/en-us/articles/15179064940439-UniFi-DNS-Records-and-Local-Hostnames), [Rogue DHCP servers](https://help.ui.com/hc/en-us/articles/19154105498007-Duplicate-IP-Addresses-and-Rogue-DHCP-Servers), [mDNS proxy](https://help.ui.com/hc/en-us/articles/12648701398807-UniFi-Gateway-Multicast-DNS-mDNS-Proxy).

| Setting | Read | Change |
|---|---|---|
| DHCP server on or off | `list_networks` | `update_vlan` (`dhcpd_enabled`) |
| DHCP range | `list_networks` | `create_vlan` (`dhcp_start`, `dhcp_stop`), `update_vlan` (`dhcpd_start`, `dhcpd_stop`) |
| DHCP lease time | `get_network_details` | `update_vlan` (`dhcpd_leasetime`) |
| DNS servers given to clients (IPv4) | Not verified | Not covered |
| DNS servers given to clients (IPv6) | `get_network_details` | `set_lan_ipv6` (`dns_auto`, `dns_servers`) |
| Default gateway given to clients | Not verified | Not covered |
| DHCP options (43, NTP, network boot, WPAD, WINS) | Not verified | Not covered |
| DHCP relay | Not verified | Not covered |
| DHCP guarding | Not verified | Not covered |
| Local DNS records (A, AAAA) | Not covered | Not covered |
| Dynamic DNS: add or remove | `list_dynamic_dns` | `create_dynamic_dns`, `delete_dynamic_dns` |
| Dynamic DNS: service and server | `list_dynamic_dns`, `get_dynamic_dns_details` | `create_dynamic_dns` (`service`, `server`), `update_dynamic_dns` (`service`, `server`) |
| Dynamic DNS: host name | `list_dynamic_dns` | `create_dynamic_dns` (`host_name`), `update_dynamic_dns` (`host_name`) |
| Dynamic DNS: login and password (the password is never shown) | `list_dynamic_dns` | `create_dynamic_dns` (`login`, `password`), `update_dynamic_dns` (`login`, `x_password`) |
| Dynamic DNS: WAN interface | `list_dynamic_dns` | `create_dynamic_dns` (`interface`), `update_dynamic_dns` (`interface`) |
| Dynamic DNS: on or off | `list_dynamic_dns` | `create_dynamic_dns` (`enabled`), `update_dynamic_dns` (`enabled`) |
| mDNS proxy mode: from Auto to Custom | `get_mdns_settings` | `set_mdns_services` (`switch_to_custom`) |
| mDNS proxy mode: any other change | `get_mdns_settings` | Not covered |
| mDNS custom services | `get_mdns_settings` | `set_mdns_services` (`add`, `remove`) |
| mDNS for one network | `get_mdns_settings` | `update_vlan` (`mdns_enabled`) |

## Internet (WAN)

Help pages: [Failover and load balancing](https://help.ui.com/hc/en-us/articles/360052548713-WAN-Failover-Load-Balancing-and-Port-Remapping-on-UniFi-Gateways), [IPv6](https://help.ui.com/hc/en-us/articles/36378535649687-Configuring-IPv6-in-UniFi), [Smart Queues](https://help.ui.com/hc/en-us/articles/12648661321367-UniFi-Gateway-Smart-Queues), [UPnP](https://help.ui.com/hc/en-us/articles/12648697125783-UniFi-Gateway-UPnP).

| Setting | Read | Change |
|---|---|---|
| IPv4 connection (DHCP, static IP, PPPoE) | Not verified | Not covered |
| WAN VLAN tag | Not verified | Not covered |
| IPv6 connection | `get_wan_ipv6` | `set_wan_ipv6` (`connection_type`) |
| IPv6 prefix delegation and its size | `get_wan_ipv6` | `set_wan_ipv6` (`prefix_delegation`, `pd_size`) |
| IPv6 DNS: automatic or manual | `get_wan_ipv6` | `set_wan_ipv6` (`dns_preference`) |
| Failover and load balancing | Not verified | Not covered |
| WAN health check (SLA) | Not verified | Not covered |
| Smart Queues | Not verified | Not covered |
| UPnP | Not covered | Not covered |
| MSS clamping | Not verified | Not covered |

## Wi-Fi networks

Help pages: [SSID and AP settings](https://help.ui.com/hc/en-us/articles/32065480092951-UniFi-WiFi-SSID-and-AP-Settings-Overview), [Creating SSIDs](https://help.ui.com/hc/en-us/articles/26136823938583-Creating-UniFi-WiFi-SSIDs), [QoS and traffic shaping](https://help.ui.com/hc/en-us/articles/204911354-UniFi-QoS-and-Traffic-Shaping), [MAC address filter](https://help.ui.com/hc/en-us/articles/18565355579799-MAC-Address-Restricting), [Passpoint](https://help.ui.com/hc/en-us/articles/25473982758551-Setting-Up-Passpoint-on-UniFi-Network).

| Setting | Read | Change |
|---|---|---|
| Add or remove an SSID | `list_wlans` | `create_wlan`, `delete_wlan` |
| Name | `list_wlans` | `create_wlan` (`name`), `update_wlan` (`name`) |
| On or off | `list_wlans` | `update_wlan` (`enabled`) |
| Password (never shown) | Not covered | `create_wlan` (`passphrase`), `update_wlan` (`x_passphrase`) |
| Network (VLAN) | `list_wlans` | `create_wlan` (`network_id`), `update_wlan` (`networkconf_id`) |
| Security type | `list_wlans` | `create_wlan` (`security`), `update_wlan` (`security`) |
| WPA version | `list_wlans` | `create_wlan` (`wpa_mode`), `update_wlan` (`wpa_mode`) |
| Radio band | `list_wlans` | `create_wlan` (`wlan_band`), `update_wlan` (`wlan_band`) |
| Hidden name | `list_wlans` | `create_wlan` (`hide_ssid`), `update_wlan` (`hide_ssid`) |
| Guest Wi-Fi | `list_wlans` | `create_wlan` (`is_guest`), `update_wlan` (`is_guest`) |
| Access points that send it, for a new SSID | `list_ap_groups` | `create_wlan` (`ap_group_ids`, `ap_group_mode`) |
| Access points that send it, for an existing SSID | Not verified | Not covered |
| Create or edit an AP group | `list_ap_groups` | Not covered |
| Schedule (`schedule`), for a new guest SSID | Not verified | `create_guest_network` (`schedule`) |
| Schedule (`schedule`), for any other SSID | Not verified | Not covered |
| Private pre-shared keys (read shows on or off, the keys are hidden) | `list_wlans` | Not covered |
| Band steering (per SSID, replaces the older access point setting) | Not verified | Not covered |
| BSS transition | Not verified | Not covered |
| Fast roaming (802.11r) | Not verified | Not covered |
| Protected management frames (PMF) | Not verified | Not covered |
| Client device isolation | Not verified | Not covered. `create_wlan` (`is_guest`) makes a guest SSID, which isolates its clients |
| Multicast enhancement | Not verified | Not covered |
| Proxy ARP | Not verified | Not covered |
| Minimum data rate | Not verified | Not covered |
| DTIM period | Not verified | Not covered |
| UAPSD | Not verified | Not covered |
| Group rekey interval | Not verified | Not covered |
| Multi-Link Operation (MLO) | Not verified | Not covered |
| Wi-Fi speed limit | Not verified | Not covered |
| MAC address filter | Not verified | Not covered |
| RADIUS MAC authentication | Not verified | Not covered |
| Passpoint (Hotspot 2.0) | Not verified | Not covered |

## Radios and access points

Help pages: [SSID and AP settings](https://help.ui.com/hc/en-us/articles/32065480092951-UniFi-WiFi-SSID-and-AP-Settings-Overview), [Minimum RSSI](https://help.ui.com/hc/en-us/articles/221321728-Understanding-and-Implementing-Minimum-RSSI), [Channel AI](https://help.ui.com/hc/en-us/articles/37367741854743-UniFi-Channel-AI-and-Automated-WiFi-Optimization).

| Setting | Read | Change |
|---|---|---|
| Channel | `get_device_radios` | `set_radio_channel` (`channel`) |
| Channel width | `get_device_radios` | `set_radio_channel` (`width_mhz`) |
| Transmit power | `get_device_radios` | `set_radio_tx_power` (`mode`, `power_dbm`) |
| Minimum RSSI | `get_device_radios` | `set_radio_min_rssi` (`enabled`, `rssi_dbm`) |
| Channel AI | Not covered | Not covered |
| Wireless meshing | Not verified | Not covered |

## Ports and switches

Help pages: [Switch settings](https://help.ui.com/hc/en-us/articles/33402927617047-UniFi-Switch-Settings), [Network loops (STP)](https://help.ui.com/hc/en-us/articles/24292724428311-Understand-and-Mitigate-Network-Loops-STP), [802.1X](https://help.ui.com/hc/en-us/articles/115004589707-MAC-Based-VLAN-Assignment-Using-802-1x-in-UniFi-Network), [MC-LAG](https://help.ui.com/hc/en-us/articles/19133507506711-Multi-Chassis-Link-Aggregation-MC-LAG-on-UniFi-Switches).

| Setting | Read | Change |
|---|---|---|
| Port on or off | `list_devices` | `set_port_state` (`enable`) |
| PoE on one port | `list_devices` | `set_port_state` (`poe_mode`) |
| Port profile on one port | `list_devices` | `set_port_state` (`portconf_id`) |
| Add or remove a port profile | `list_port_profiles` | `create_port_profile`, `delete_port_profile` |
| Profile: name | `list_port_profiles` | `create_port_profile` (`name`), `update_port_profile` (`name`) |
| Profile: native network | `list_port_profiles` | `create_port_profile` (`native_networkconf_id`), `update_port_profile` (`native_networkconf_id`) |
| Profile: tagged networks | `list_port_profiles` | `create_port_profile` (`forward`, `tagged_networkconf_ids`), `update_port_profile` (`forward`, `tagged_networkconf_ids`) |
| Profile: PoE | `list_port_profiles` | `create_port_profile` (`poe_mode`), `update_port_profile` (`poe_mode`) |
| Link speed and duplex | Not verified | Not covered |
| Port mirroring | Not verified | Not covered |
| Port aggregation and MC-LAG | Not verified | Not covered |
| Port isolation | Not verified | Not covered |
| Storm control | Not verified | Not covered |
| Spanning tree (RSTP), edge port and BPDU guard | Not verified | Not covered |
| 802.1X control | Not verified | Not covered |
| Jumbo frames | Not verified | Not covered |
| Flow control | Not verified | Not covered |

## Devices

Help pages: [Updates](https://help.ui.com/hc/en-us/articles/7605005245975-UniFi-Updates), [SNMP](https://help.ui.com/hc/en-us/articles/33502980942615-SNMP-Monitoring-in-UniFi-Network), [Device SSH](https://help.ui.com/hc/en-us/articles/204909374-Connecting-to-UniFi-with-Debug-Tools-SSH), [Changing a subnet](https://help.ui.com/hc/en-us/articles/16602606163991-Changing-a-Virtual-Network-Subnet).

| Setting | Read | Change |
|---|---|---|
| Name | `list_devices`, `get_device_stats` | `rename_device` (`name`) |
| Firmware of access points and switches | `list_devices`, `get_firmware_update_status` | `start_firmware_update` |
| Firmware of the gateway or console | `get_console_firmware` | Not covered |
| Automatic updates and release channel | Not covered | Not covered |
| Status light: on or off, color, brightness | `list_devices` | `set_device_led` (`state`, `color`, `brightness`) |
| Etherlighting of one switch | `list_devices` | `set_etherlighting` (`mode`, `behavior`, `brightness`, `led_mode`) |
| Etherlighting colors of the site | `get_etherlighting_colors` | `set_etherlighting_colors` (`speed`, `network`) |
| Screen of one switch | `list_devices` | `set_device_screen` (`brightness`, `idle_timeout`, `night_mode`, `rotation`, `follow_site`) |
| Screen defaults of the site | Not covered. A preview of `set_screen_defaults` (`dry_run`) shows the current value | `set_screen_defaults` (`enabled`, `brightness`, `idle_timeout`, `touch`) |
| Static IP (network override) | Not verified | Not covered |
| SNMP location and contact | Not verified | Not covered |
| Device SSH login and keys | Not covered | Not covered |

## Clients

Help page: [DNS records and local hostnames](https://help.ui.com/hc/en-us/articles/15179064940439-UniFi-DNS-Records-and-Local-Hostnames). The rows that show a field name come from client records listed in [#219](https://github.com/pete-builds/mcp-unifi/issues/219).

| Setting | Read | Change |
|---|---|---|
| Name (read for clients that are connected or have a fixed IP) | `list_clients`, `get_client_stats`, `list_dhcp_leases` | `update_clients` (`name`), `create_static_dhcp_lease` (`name`), `update_static_dhcp_lease` (`name`) |
| Note (read for clients that are connected or have a fixed IP) | `list_clients`, `list_dhcp_leases` | `update_clients` (`note`) |
| Fixed IP address | `list_dhcp_leases` | `create_static_dhcp_lease` (`mac`, `ip`, `network_id`, `hostname`), `update_static_dhcp_lease` (`fixed_ip`, `network_id`), `delete_static_dhcp_lease` |
| Local DNS record | `list_dhcp_leases` | `update_static_dhcp_lease` (`local_dns_record`) |
| Block or unblock (read is a flag on connected clients, not a list of blocked ones) | `list_clients` | `block_client`, `unblock_client`, `quarantine_client` (`reason`) |
| Icon (`dev_id_override`) | Not verified | Not covered |
| Network override (`virtual_network_override_id`) | Not verified | Not covered |
| Lock to one access point (`fixed_ap_mac`) | Not verified | Not covered |
| User group with a speed limit (`usergroup_id`) | Not verified | Not covered |

## Firewall and zones

Help pages: [Zone-based firewall](https://help.ui.com/hc/en-us/articles/115003173168-Zone-Based-Firewalls-in-UniFi), [Port forwarding](https://help.ui.com/hc/en-us/articles/235723207-UniFi-Gateway-Port-Forwarding), [NAT](https://help.ui.com/hc/en-us/articles/16437942532759-DNAT-SNAT-and-Masquerading-in-UniFi), [Switch ACLs](https://help.ui.com/hc/en-us/articles/23352709241495-UniFi-Switches-and-Access-Control-Lists-ACLs).

| Setting | Read | Change |
|---|---|---|
| Zones and the networks in them | `list_firewall_zones` | Not covered |
| Zone policy: add or remove | `list_firewall_policies` | `create_firewall_policy`, `delete_firewall_policy` |
| Zone policy: name and description | `list_firewall_policies` | `create_firewall_policy` (`name`, `description`), `update_firewall_policy` (`name`, `description`) |
| Zone policy: on or off | `list_firewall_policies` | `create_firewall_policy` (`enabled`), `update_firewall_policy` (`enabled`) |
| Zone policy: allow, block or reject | `list_firewall_policies` | `create_firewall_policy` (`action`), `update_firewall_policy` (`action`) |
| Zone policy: source | `list_firewall_policies` | `create_firewall_policy` (`source_zone`, `source_network_ids`, `source_addresses`), `update_firewall_policy` (`source`) |
| Zone policy: destination and ports | `list_firewall_policies` | `create_firewall_policy` (`destination_zone`, `destination_network_ids`, `destination_addresses`, `destination_ports`), `update_firewall_policy` (`destination`) |
| Zone policy: IP version and protocol | `list_firewall_policies` | `create_firewall_policy` (`ip_version`, `protocol`), `update_firewall_policy` (`ipProtocolScope`) |
| Zone policy: connection state | `list_firewall_policies` | `create_firewall_policy` (`connection_states`), `update_firewall_policy` (`connectionStateFilter`) |
| Zone policy: allow return traffic, for a new policy | `list_firewall_policies` | `create_firewall_policy` (`allow_return_traffic`) |
| Zone policy: logging | `list_firewall_policies` | `create_firewall_policy` (`logging`), `update_firewall_policy` (`logging`) |
| Zone policy: schedule | `list_firewall_policies` | Not covered. `update_firewall_policy` (`schedule`) passes the field on, but its format is not known |
| Zone policy: IPsec match | `list_firewall_policies` | Not covered. `update_firewall_policy` (`ipsecFilter`) passes the field on, but its format is not documented |
| Zone policy: order | `list_firewall_policies` | Not covered |
| Old firewall rule: add or remove | `list_firewall_rules` | `create_firewall_rule`, `delete_firewall_rule` |
| Old firewall rule: name, on or off | `list_firewall_rules` | `create_firewall_rule` (`name`, `enabled`), `update_firewall_rule` (`name`, `enabled`) |
| Old firewall rule: ruleset | `list_firewall_rules` | `create_firewall_rule` (`ruleset`) |
| Old firewall rule: action, protocol and order | `list_firewall_rules` | `create_firewall_rule` (`action`, `protocol`, `rule_index`), `update_firewall_rule` (`action`, `protocol`, `rule_index`) |
| Old firewall rule: source | `list_firewall_rules` | `create_firewall_rule` (`src_address`, `src_port`, `src_networkconf_id`, `src_networkconf_type`, `src_firewallgroup_ids`), `update_firewall_rule` (`src_address`, `src_port`, `src_networkconf_id`) |
| Old firewall rule: destination | `list_firewall_rules` | `create_firewall_rule` (`dst_address`, `dst_port`, `dst_networkconf_id`, `dst_networkconf_type`, `dst_firewallgroup_ids`), `update_firewall_rule` (`dst_address`, `dst_port`, `dst_networkconf_id`) |
| Old firewall rule: logging, for a new rule | `list_firewall_rules` | `create_firewall_rule` (`logging`) |
| Address and port groups | `list_firewall_groups`, `get_firewall_group_details` | `create_firewall_group` (`name`, `group_type`, `members`), `update_firewall_group` (`name`, `members`), `delete_firewall_group` |
| Port forward: add or remove | `list_port_forwards` | `create_port_forward`, `delete_port_forward` |
| Port forward: name, on or off | `list_port_forwards` | `create_port_forward` (`name`, `enabled`), `update_port_forward` (`name`, `enabled`) |
| Port forward: allowed source, port and protocol | `list_port_forwards` | `create_port_forward` (`src`, `dst_port`, `proto`), `update_port_forward` (`src`, `dst_port`, `proto`) |
| Port forward: internal address and port | `list_port_forwards` | `create_port_forward` (`fwd`, `fwd_port`), `update_port_forward` (`fwd`, `fwd_port`) |
| Port forward: logging, for a new forward | `list_port_forwards` | `create_port_forward` (`log`) |
| Port forward: WAN interface | Not verified | Not covered |
| NAT rules (source, destination, masquerade) | Not covered | Not covered |
| Switch ACL rules | Not covered | Not covered |

The old rules exist only on sites that do not use the zone-based firewall. See [UniFi Network 11](/mcp-unifi/guides/network-11/).

## Traffic rules and routing

Help pages: [Traffic and policy management](https://help.ui.com/hc/en-us/articles/5546542486551-Traffic-Policy-Management-in-UniFi), [Policy-based routing](https://help.ui.com/hc/en-us/articles/12566175125783-UniFi-Gateway-Policy-Based-Routing), [Country restriction](https://help.ui.com/hc/en-us/articles/12567758783383-UniFi-Gateway-Country-Restriction), [QoS and traffic shaping](https://help.ui.com/hc/en-us/articles/204911354-UniFi-QoS-and-Traffic-Shaping), [OSPF](https://help.ui.com/hc/en-us/articles/12115251061143-UniFi-Gateway-OSPF-Advanced), [BGP](https://help.ui.com/hc/en-us/articles/16271338193559-UniFi-Border-Gateway-Protocol-BGP).

| Setting | Read | Change |
|---|---|---|
| Traffic rule: on or off | `list_traffic_rules` | `create_traffic_rule` (`enabled`), `update_traffic_rule` (`enabled`), `toggle_traffic_rule` (`enabled`) |
| Traffic rule: block or allow | `list_traffic_rules` | `create_traffic_rule` (`action`), `update_traffic_rule` (`action`) |
| Traffic rule: devices | `list_traffic_rules` | `create_traffic_rule` (`target_devices`), `update_traffic_rule` (`target_devices`) |
| Traffic rule: what it matches (internet, domain, IP, app, region) | `list_traffic_rules`, `get_traffic_rule_details` | `create_traffic_rule` (`matching_target`, `domains`, `ip_addresses`, `app_ids`, `regions`), `update_traffic_rule` (`matching_target`) |
| Traffic rule: remove | `list_traffic_rules` | Not covered |
| Traffic rule: speed limit (QoS) | Not verified | Not covered |
| Policy-based route: on or off | `list_traffic_routes` | `update_traffic_route` (`enabled`), `toggle_traffic_route` (`enabled`) |
| Policy-based route: what it matches | `list_traffic_routes`, `get_traffic_route_details` | `update_traffic_route` (`matching_target`, `domains`, `ip_addresses`) |
| Policy-based route: where it goes | `list_traffic_routes` | `update_traffic_route` (`next_hop`, `network_id`) |
| Policy-based route: kill switch | `list_traffic_routes` | `update_traffic_route` (`kill_switch_enabled`) |
| Policy-based route: add or remove | `list_traffic_routes` | Not covered |
| Static route: add or remove | `list_routes` | `create_route`, `delete_route` |
| Static route: name, on or off | `list_routes` | `create_route` (`name`, `enabled`), `update_route` (`name`, `enabled`) |
| Static route: destination, next hop and distance | `list_routes`, `get_route_details` | `create_route` (`destination`, `next_hop`, `distance`), `update_route` (`static-route_network`, `static-route_nexthop`, `static-route_distance`) |
| OSPF | Not covered | Not covered |
| BGP | Not covered | Not covered |

## VPN

Help pages: [Introduction to VPNs](https://help.ui.com/hc/en-us/articles/7951513517079-UniFi-Gateway-Introduction-to-VPNs), [WireGuard client](https://help.ui.com/hc/en-us/articles/16357883221015-UniFi-Gateway-WireGuard-VPN-Client), [OpenVPN site-to-site](https://help.ui.com/hc/en-us/articles/12646699585047-UniFi-Gateway-OpenVPN-Site-to-Site), [SD-WAN](https://help.ui.com/hc/en-us/articles/16750417515159-UniFi-Gateway-Setting-Up-SD-WAN-with-UniFi-Site-Manager-and-Fabrics).

| Setting | Read | Change |
|---|---|---|
| Teleport on or off | `get_teleport_config` | `set_teleport_enabled` (`enabled`) |
| WireGuard VPN server | `get_teleport_config` | Not covered |
| OpenVPN and L2TP VPN server | Not verified | Not covered |
| VPN users and client profiles | Not covered | Not covered |
| VPN client (WireGuard, OpenVPN) | Not verified | Not covered |
| Site-to-site VPN (IPsec, OpenVPN) | Not verified | Not covered |
| SD-WAN (Site Magic) | Not covered | Not covered |

## Guest portal

Help page: [Hotspots and captive portals](https://help.ui.com/hc/en-us/articles/115000166827-UniFi-Hotspots-and-Captive-Portals).

| Setting | Read | Change |
|---|---|---|
| Portal on or off | `get_guest_portal` (`portal_enabled`) | `set_guest_portal` (`portal_enabled`) |
| Sign-in type (click-through, hotspot, custom) | `get_guest_portal` (`auth`) | `set_guest_portal` (`auth`) |
| Session length | `get_guest_portal` (`expire`, `expire_number`, `expire_unit`) | `set_guest_portal` (`expire_minutes`) |
| Networks that guests cannot reach | `get_guest_portal` (`restricted_subnet_1`, `restricted_subnet_2`, `restricted_subnet_3`) | `set_guest_portal` (`restricted_subnet_1`, `restricted_subnet_2`, `restricted_subnet_3`) |
| Redirect after sign-in | `get_guest_portal` (`redirect_enabled`, `redirect_url`) | Not covered |
| Vouchers on or off | `get_guest_portal` (`voucher_enabled`) | Not covered |
| Payment on or off | `get_guest_portal` (`payment_enabled`) | Not covered |
| Facebook Wi-Fi | `get_guest_portal` (`facebook_wifi_enabled`) | Not covered |
| Shared portal password | Not covered | Not covered |
| Voucher codes | Not covered | Not covered |
| External portal server | Not covered | Not covered |
| Landing page: customised, yes or no | `get_guest_portal` (`portal_customized`) | Not covered |
| Landing page: text, colours and pictures | Not covered | Not covered |

## Threat management and content filtering

Help pages: [IDS/IPS](https://help.ui.com/hc/en-us/articles/360006893234-UniFi-Gateway-Intrusion-Detection-and-Prevention-IDS-IPS), [Honeypot](https://help.ui.com/hc/en-us/articles/12569193992727-UniFi-Gateway-Honeypot), [Ad blocking](https://help.ui.com/hc/en-us/articles/9794438523799-UniFi-Gateway-Ad-Blocking), [Content and domain filtering](https://help.ui.com/hc/en-us/articles/12568927589143-Content-and-Domain-Filtering-in-UniFi).

| Setting | Read | Change |
|---|---|---|
| Threat management: off, detect or block | `get_threat_management` (`enabled`, `mode`) | `set_threat_management` (`enabled`, `mode`) |
| Signature categories | `get_threat_management` (`enabled_signature_categories`) | `set_threat_management` (`signature_categories`) |
| Networks that are inspected | `get_threat_management` (`enabled_networks`) | Not covered |
| Honeypots | `list_honeypots`, `get_threat_management` (`honeypot_enabled`) | `create_honeypot` (`network_id`, `ip`), `delete_honeypot` |
| Ad blocking | `get_threat_management` (`ad_blocking_enabled`) | Not covered |
| Endpoint scanning | `get_threat_management` (`endpoint_scanning`) | Not covered |
| DNS filtering on or off | `get_threat_management` (`dns_filtering`) | Not covered |
| DNS Shield (encrypted DNS) | Not covered | Not covered |
| Content filter: add | `list_content_filters` | Not covered |
| Content filter: remove | `list_content_filters` | `delete_content_filter` |
| Content filter: name, on or off | `list_content_filters` | `update_content_filter` (`name`, `enabled`) |
| Content filter: categories and safe search | `list_content_filters` | `update_content_filter` (`categories`, `safe_search`) |
| Content filter: allowed and blocked domains | `list_content_filters`, `get_content_filter_details` | `update_content_filter` (`allow_list`, `block_list`) |
| Content filter: clients and networks | `list_content_filters` | `update_content_filter` (`client_macs`, `network_ids`) |
| Content filter: schedule | `list_content_filters` | `update_content_filter` (`schedule`) |

## System and backups

Help pages: [Backups](https://help.ui.com/hc/en-us/articles/360008976393-Backups-and-Migration-in-UniFi), [System logs and SIEM](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs-SIEM-Integration), [Traffic logging](https://help.ui.com/hc/en-us/articles/32201256219799-Traffic-Flows-and-Traffic-Logging-in-UniFi-Network), [Admins](https://help.ui.com/hc/en-us/articles/28692158912279-Adding-Admins-in-UniFi), [Remote management](https://help.ui.com/hc/en-us/articles/20680072882967-UniFi-Remote-Management-via-Site-Manager).

| Setting | Read | Change |
|---|---|---|
| Console name | `get_console_info` | Not covered |
| Time zone (`timezone`) | `get_system_info` | Not covered |
| Remote management | `get_console_info` | Not covered |
| Admins and roles | Not covered | Not covered |
| System log and SIEM export | Not covered | Not covered |
| NetFlow (IPFIX) | Not covered | Not covered |
| SNMP | Not covered | Not covered |
| RADIUS profiles | Not covered | Not covered |
| UniFi's own system backups: schedule, download and restore | Not covered | Not covered |

This server makes its own, partial backup with `backup_config`. It is not a UniFi backup file. See [Backup and Restore](/mcp-unifi/guides/backup-restore/).

## Protect

Help pages: [Recording modes](https://help.ui.com/hc/en-us/articles/27723320017815-UniFi-Protect-Recording-Modes-Schedules), [Camera zones](https://help.ui.com/hc/en-us/articles/360056987954-UniFi-Protect-Manage-Camera-Zones), [Storage and retention](https://help.ui.com/hc/en-us/articles/29393161732119-Managing-Storage-and-Retention-in-UniFi-Protect), [Alarm system](https://help.ui.com/hc/en-us/articles/44768435513495-UniFi-Protect-Alarm-System).

| Setting | Read | Change |
|---|---|---|
| Recording mode | `list_cameras`, `get_camera` | `set_camera_recording_mode` (`mode`), `provision_camera` (`recording_mode`) |
| Retention | `get_camera` | `provision_camera` (`retention_days`) |
| Motion sensitivity | `get_camera` | `set_motion_sensitivity` (`sensitivity`), `provision_camera` (`sensitivity`) |
| Privacy for the whole picture | `get_camera` | `set_camera_privacy_mode` (`enabled`), `provision_camera` (`privacy_enabled`) |
| Camera name | `list_cameras` | Not covered |
| Camera firmware | `list_camera_firmware` | Not covered |
| Seconds recorded before and after an event | `get_camera` | Not covered |
| Recording schedule | Not verified | Not covered |
| Detection, exclusion and privacy zones | Not verified | Not covered |
| Alarm system | Not covered | Not covered |

The field names behind privacy and motion sensitivity are not confirmed on a real camera. See [Compatibility](/mcp-unifi/reference/compatibility/#known-limitations).

## Access

Help pages: [Policies and schedules](https://help.ui.com/hc/en-us/articles/17784610114199-Configuring-Access-Policies-and-Schedules-in-UniFi-Access), [Unlock schedules](https://help.ui.com/hc/en-us/articles/17458654970007-Configuring-Door-Unlock-Schedules-in-UniFi-Access), [Unlock methods](https://help.ui.com/hc/en-us/articles/17459303874327-Configuring-Door-Unlock-Methods-in-UniFi-Access), [Visitors](https://help.ui.com/hc/en-us/articles/29026499254935-Configuring-Visitor-Schedules-in-UniFi-Access), [Emergency mode](https://help.ui.com/hc/en-us/articles/17784702059415-Activating-Emergency-Mode-in-UniFi-Access).

The Access module only reads, by choice: changes wait for [session-token sign-in](/mcp-unifi/reference/access/).

| Setting | Read | Change |
|---|---|---|
| Doors | `list_doors`, `get_door` | Not covered |
| Door groups | `list_door_groups` | Not covered |
| Access policies and their schedules | `list_access_policies`, `get_access_policy` | Not covered |
| Users | `list_access_users` | Not covered |
| Credentials (NFC, PIN, mobile) | `list_credentials`, `get_credential`, `audit_expiring_credentials` | Not covered |
| Visitors | `list_visitors`, `get_visitor` | Not covered |
| Hubs and readers | `list_access_devices`, `get_access_device` | Not covered |
| Door unlock schedule | Not verified | Not covered |
| Unlock methods of a reader | Not verified | Not covered |
| Emergency mode (evacuation, lockdown) | Not covered | Not covered |

UniFi Talk, Drive and Connect are outside this server's scope, so they have no table.

## Tools that are not one setting

These tools do a whole job, run an action, or report on the site. They are here so that every tool has a place on this page.

| Job | Tools |
|---|---|
| Set up several things in one call | `create_iot_network` (`name`, `vlan_id`, `subnet`, `passphrase`, `hide_ssid`, `isolate`, `main_lan_subnet`), `create_guest_network` (`name`, `ssid`, `vlan_id`, `subnet`, `passphrase`, `hide_ssid`, `schedule`, `main_lan_subnet`), `provision_homelab_service` (`name`, `mac`, `ip`, `network_id`, `ports`, `wan_expose`) |
| Back up, restore and compare | `backup_config`, `restore_config` (`backup_json`), `audit_network_drift` |
| Confirm a change that waits for approval | `confirm_destructive_action` |
| Act on a device, a client or the WAN | `restart_device`, `locate_device` (`on`), `reconnect_client`, `trigger_speedtest` |
| Check the site's health | `diagnose_site`, `get_site_health`, `get_wan_status`, `get_gateway_stats`, `get_console_health`, `get_anomalies`, `get_speedtest_results` |
| Look at clients and traffic | `get_client_sessions`, `list_top_talkers` |
| Look at events and threats | `list_events`, `list_alarms`, `list_threat_detections`, `audit_open_ports` |
| Look at cameras | `get_snapshot`, `get_event_thumbnail`, `list_motion_events`, `list_smart_detections`, `list_recordings`, `list_doorbell_messages` |
| Look at door access | `get_access_system_info`, `list_access_events`, `get_recent_access_events`, `list_failed_access_attempts`, `summarize_access_activity` |
