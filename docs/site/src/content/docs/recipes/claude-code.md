---
draft: false
title: Claude Code
description: Register mcp-unifi with Claude Code over stdio or Streamable HTTP.
---

## Your network, read-only (stdio)

Claude Code starts the server itself:

```bash
claude mcp add --transport stdio --scope user unifi \
  --env MCP_TRANSPORT=stdio \
  --env STUB_MODE=false \
  --env MCP_UNIFI_READONLY=true \
  --env UNIFI_HOST=192.168.1.1 \
  --env UNIFI_API_KEY=<your-local-api-key> \
  -- uvx --from git+https://github.com/pete-builds/mcp-unifi@v0.37.1 mcp-unifi
```

The gateway address and API key are yours to fill in: create the key on the gateway under **Settings → Control Plane → Integrations → Create API Key**. The config file is plain text on disk, so keep it private.

- `STUB_MODE=false` makes the server read your gateway. The default, `true`, answers from a simulator with made-up devices. To try it with no gateway, set it to `true` and leave out the host and key.
- `MCP_UNIFI_READONLY=true` hides and refuses every tool that would change your network. Read [Before you allow writes](https://github.com/pete-builds/mcp-unifi#before-you-allow-writes) before you remove it.
- `uvx` comes from [uv](https://docs.astral.sh/uv/). git must be installed too. The first start downloads and builds the package, so it is slower than later ones.

## A running container (HTTP)

Start the server first. The HTTP transport refuses to start without a bearer token. This runs the simulator, which needs no gateway:

```bash
export MCP_UNIFI_TOKEN=$(openssl rand -hex 32)
docker run -d --rm -p 3714:3714 \
  -e STUB_MODE=true \
  -e MCP_UNIFI_AUTH_TOKENS="$MCP_UNIFI_TOKEN" \
  --name mcp-unifi ghcr.io/pete-builds/mcp-unifi:latest
```

For your own gateway, follow the [Docker guide](/mcp-unifi/install/docker/) and set `MCP_UNIFI_READONLY=true`.

Register it with the token:

```bash
claude mcp add --transport http --scope user unifi http://localhost:3714/mcp \
  --header "Authorization: Bearer $MCP_UNIFI_TOKEN"
```

## Check it

```bash
claude mcp list
```

```text
unifi: http://localhost:3714/mcp (HTTP) - ✔ Connected
```

**Tested where:** the HTTP form was run with Claude Code 2.1.358 on Linux against a local stub server. The stdio command follows the Claude Code docs; its connection was not checked in that run.

## Sample prompts

Once registered, these prompts hit the right tools:

- **"list my UniFi devices"** → `list_devices`
- **"create a guest VLAN on 10.50.0.0/24 with SSID 'guests' and passphrase 'hunter2hunter2'"** → `create_guest_network` (ask for a dry run first)
- **"show me motion events from the front camera in the last hour"** → `list_motion_events` (requires Protect enabled)
- **"what ports do I have forwarded to the outside?"** → `list_port_forwards` or `audit_open_ports`
- **"is my controller's config drifted from the YAML spec at infra/unifi.yaml?"** → `audit_network_drift`
- **"snapshot my UniFi config to backup.json"** → `backup_config`

## Multi-site

If you have more than one controller, register the server with `MCP_UNIFI_CONTROLLERS_FILE` configured (see [Multi-Site Setup](/mcp-unifi/guides/multi-site/)). Then in Claude Code:

- **"list devices on the office controller"** → `list_devices(controller="office")`
- **"create a guest VLAN on the home controller, dry-run first"** → `create_guest_network(..., controller="home", dry_run=True)`
