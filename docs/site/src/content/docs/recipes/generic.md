---
draft: false
title: Any MCP Client
description: The values any MCP client needs to run or reach mcp-unifi.
---

A client that supports MCP can use mcp-unifi in one of two ways. File names and key names differ between clients; the values do not.

## The client starts the server (stdio)

| Setting | Value |
|---|---|
| Command | `uvx` |
| Arguments | `--from`, `git+https://github.com/pete-builds/mcp-unifi@v0.37.0`, `mcp-unifi` |
| Environment | `MCP_TRANSPORT=stdio`, `STUB_MODE=false`, `MCP_UNIFI_READONLY=true`, `UNIFI_HOST`, `UNIFI_API_KEY` |

Many clients use this JSON shape:

```json
{
  "mcpServers": {
    "unifi": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/pete-builds/mcp-unifi@v0.37.0",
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

`MCP_TRANSPORT=stdio` is required. The default is HTTP, and the server then exits because it has no token.

## The client connects to a running server (Streamable HTTP)

Start the server first. The HTTP transport refuses to start without a bearer token. This runs the simulator, which needs no gateway:

```bash
export MCP_UNIFI_TOKEN=$(openssl rand -hex 32)
docker run -d --rm -p 3714:3714 \
  -e STUB_MODE=true \
  -e MCP_UNIFI_AUTH_TOKENS="$MCP_UNIFI_TOKEN" \
  --name mcp-unifi ghcr.io/pete-builds/mcp-unifi:latest
```

For your own gateway, follow the [Docker guide](/mcp-unifi/install/docker/) and set `MCP_UNIFI_READONLY=true`.

| Setting | Value |
|---|---|
| Transport | Streamable HTTP (not SSE) |
| URL | `http://<server>:3714/mcp` |
| Header | `Authorization: Bearer <token>` |

An MCP client library opens a session with `initialize` before it calls a tool. A bare `tools/list` request sent with `curl` is refused with `400 Bad Request: Missing session ID`. To check only that the server is up, use `curl http://<server>:3714/health`, which needs no token.

## What the client must handle

- **Text and structured content.** Both carry the full data by default, so a client that shows only one of them still works.
- **`isError`.** It is set on every failure and refusal. The text says what went wrong, and whether something was created or left behind. Do not treat every failure as "nothing changed".
- **Two-step deletes.** By default a delete returns a preview and a token, and `confirm_destructive_action` runs it.
- **Elicitation**, only if you set `MCP_UNIFI_APPROVAL=elicit`. A client without it is refused every high or critical risk change.
