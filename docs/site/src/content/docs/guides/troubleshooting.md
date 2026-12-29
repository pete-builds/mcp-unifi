---
draft: false
title: Troubleshooting
description: Fixes by symptom and by the exact error message.
---

Find the message you see. Text in `<angle brackets>` changes with your setup.

Where the server's log is:

- **Docker:** `docker compose logs mcp-unifi`
- **Claude Desktop:** `~/Library/Logs/Claude/mcp-server-unifi.log` on macOS, `%APPDATA%\Claude\logs\mcp-server-unifi.log` on Windows

## The server does not start

```text
HTTP transport requires MCP_UNIFI_AUTH_TOKENS.
```

The default transport is HTTP, which needs a token. If your client starts the server itself (Claude Desktop, `uvx`, `pipx`), set `MCP_TRANSPORT=stdio`. If you run a container, set `MCP_UNIFI_AUTH_TOKENS`.

```text
Real mode requires controller config.
```

`STUB_MODE=false` needs `UNIFI_HOST` and `UNIFI_API_KEY`, or `MCP_UNIFI_CONTROLLERS_FILE`.

**The client reports that `uvx` was not found, or a timeout on first start.** Install [uv](https://docs.astral.sh/uv/) and git. A desktop app may not see your shell's `PATH`: put the full path to `uvx` in `command`. The first start downloads and builds the package; run the same `uvx` command once in a terminal to fill the cache.

## The data is not mine

```text
NOTE: this answer is simulated sample data, not your network.
```

Stub mode is on. It is the default. Set `STUB_MODE=false` and restart. The server adds this line only when a gateway is also configured. Three devices named like a sample home with no such note means stub mode with no gateway configured.

## An empty answer

An empty list should mean the controller answered with nothing. Check these first:

- **`list_firewall_rules` is empty.** Your site probably uses the Zone-Based Firewall. Every site on Network 11 does. Call `list_firewall_policies`.
- **`list_events` or `list_alarms` is empty.** They look back 24 hours by default. Pass a larger `hours`.
- **You run a release before 0.36.0.** Several failed reads came back as an empty list. Upgrade before you trust "nothing there".

If a list is still empty and the UniFi app shows records, that is a bug worth [reporting](https://github.com/pete-builds/mcp-unifi/issues/new/choose).

## Only a summary, no records

```text
Full result is in structuredContent.
```

Your client shows the model only the text part of an answer. Remove `MCP_UNIFI_COMPACT_RESPONSES=true`. Releases 0.19.0 to 0.27.0 did this by default: upgrade.

A client that shows only the structured part gets the same records there. If yours cannot read it, set `MCP_UNIFI_FORCE_FULL_TEXT_RESPONSES=true`.

## The client cannot reach the server

**HTTP 401 from `/mcp`.** The `Authorization: Bearer <token>` header is missing or does not match a token in `MCP_UNIFI_AUTH_TOKENS`.

```text
Session not found
```

The server restarted and the client kept its old session. Retry once. If it does not recover, reconnect the server in the client.

**A container on another machine is not reachable.** `localhost` in the client config means the client's own machine. Use the server's address, and check that port `3714` is open to it.

## The server cannot reach the gateway

```text
UniFi connection failed: <reason>
```

Check `UNIFI_HOST` (an address with no `https://`), and that the machine that runs the server can reach the gateway. Inside a container, a VLAN or firewall rule can block it.

```text
UniFi GET <path> returned 401
```

The API key is wrong, deleted, or from another console. Create one under **Settings → Control Plane → Integrations**.

```text
Protect GET <path> returned 401
```

Seen on UniFi OS 5.x with a key that works for Network. Set `UNIFI_PROTECT_API=integration`, or `protect_api: integration` in the controllers file. See [Protect tools](/mcp-unifi/reference/protect/#real-mode-prerequisites) for what that API lacks.

```text
UniFi TLS verification failed for <url>.
```

TLS verification or a pinned certificate is on and the console's certificate does not match. A firmware update can replace it. Compare the new fingerprint on the console before you re-pin. Do not turn verification off to get past it. See [Certificate pinning](/mcp-unifi/reference/configuration/#certificate-pinning).

```text
Unknown controller '<name>'. Available: <names>.
```

Pass one of the listed names as `controller`, or set `MCP_UNIFI_DEFAULT_CONTROLLER`.

## A change was refused or is in doubt

```text
create_firewall_rule refused: this site uses the Zone-Based Firewall
```

Use `create_firewall_policy`, `update_firewall_policy` or `delete_firewall_policy`.

```text
already has a user record on the controller (api.err.MacUsed)
```

The controller knows this device already. Use `update_static_dhcp_lease` with the same MAC.

```text
The outcome is unknown: the controller may have applied the change.
```

The connection broke after the request was sent. **Do not retry yet.** Read the matching list first. A retry can apply the change twice.

```text
it exists on the console and was not created a second time
```

The network or WLAN **was created**, but the server could not read it back. Do not create it again. Find it with `list_networks` or `list_wlans`.

**A multi-step tool failed with `"rollback_complete": false`.** Something was left on the controller. `partial` and `rolled_back` in the answer say what. Remove what you do not want.

```text
this client did not declare the MCP elicitation capability
```

`MCP_UNIFI_APPROVAL=elicit` is on and your client cannot show the approval question. Use a client that can, or make the change yourself in the UniFi app.

**A write tool is missing from the list.** Read-only mode is on, or the client's token scope or policy file does not allow it. That is by design. See [Read-only mode](/mcp-unifi/guides/security/#read-only-mode).

## Report a problem

[Open an issue](https://github.com/pete-builds/mcp-unifi/issues/new/choose). Give the console model, UniFi OS version, Network version, mcp-unifi version and client: most bugs depend on one of them. [Compatibility](/mcp-unifi/reference/compatibility/#which-version-do-i-have) says where to find each.

Remove private data before you paste. The server masks passwords and keys, but **not** these: your public IP address, device and client names, MAC addresses, serial numbers, SSIDs, email addresses, location names, and the names of people in Access. Replace each with a placeholder, and use the same placeholder for the same value so the links between records survive. Never paste an API key, a bearer token, or your client config file with the key in it.

For a security problem, do not open an issue. Follow the [security policy](https://github.com/pete-builds/mcp-unifi/blob/main/SECURITY.md).
