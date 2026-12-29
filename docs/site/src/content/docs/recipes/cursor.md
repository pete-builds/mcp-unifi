---
draft: false
title: Cursor
description: Configure Cursor to use mcp-unifi over stdio or Streamable HTTP.
---

Cursor reads `.cursor/mcp.json` in a project, or `~/.cursor/mcp.json` for every project. Restart Cursor after you edit it.

**Tested where:** not run in Cursor. The format follows Cursor's documentation.

## Your network, read-only (stdio)

```json
{
  "mcpServers": {
    "unifi": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/pete-builds/mcp-unifi@v0.36.1",
        "mcp-unifi"
      ],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "STUB_MODE": "false",
        "MCP_UNIFI_READONLY": "true",
        "UNIFI_HOST": "192.168.1.1",
        "UNIFI_API_KEY": "<your-local-api-key>"
      }
    }
  }
}
```

The gateway address and API key are yours to fill in: create the key on the gateway under **Settings → Control Plane → Integrations → Create API Key**. The config file is plain text on disk, so keep it private.

- `STUB_MODE=false` makes the server read your gateway. The default, `true`, answers from a simulator with made-up devices. To try it with no gateway, set it to `true` and leave out the host and key.
- `MCP_UNIFI_READONLY=true` hides and refuses every tool that would change your network. Read [Before you allow writes](https://github.com/pete-builds/mcp-unifi#before-you-allow-writes) before you remove it.
- `uvx` comes from [uv](https://docs.astral.sh/uv/). git must be installed too. The first start downloads and builds the package, so it is slower than later ones.

Do not commit a project `mcp.json` that holds your API key.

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

```json
{
  "mcpServers": {
    "unifi": {
      "url": "http://localhost:3714/mcp",
      "headers": {
        "Authorization": "Bearer <your-token>"
      }
    }
  }
}
```
