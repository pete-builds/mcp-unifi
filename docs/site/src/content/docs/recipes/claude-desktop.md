---
draft: false
title: Claude Desktop
description: Configure Claude Desktop to use mcp-unifi, on this computer or through a running container.
---

Claude Desktop starts the server itself, as a local program. That is the recommended setup. It is configured in `claude_desktop_config.json`:

- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

After editing, **fully quit and reopen Claude Desktop**.

**Tested where:** the `uvx` config was tested on macOS (Apple silicon) in stub mode. Not yet tested on Windows.

## Your network, read-only

```json
{
  "mcpServers": {
    "unifi": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/pete-builds/mcp-unifi@v0.37.1",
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

Start a new conversation and ask "list my UniFi devices".

If it does not start, see [Troubleshooting](/mcp-unifi/guides/troubleshooting/).

## Use a container that already runs

`claude_desktop_config.json` starts local programs only. A `url` entry there does not work, and a custom connector added in Claude's settings connects from Anthropic's cloud, so it cannot reach a server on your LAN. Use a small local bridge. [`mcp-remote`](https://www.npmjs.com/package/mcp-remote) is a third-party package, not part of this project, and needs Node.js 18 or newer:

```json
{
  "mcpServers": {
    "unifi": {
      "command": "npx",
      "args": [
        "-y",
        "mcp-remote@0.20.0",
        "http://localhost:3714/mcp",
        "--header",
        "Authorization:${AUTH_HEADER}"
      ],
      "env": {
        "AUTH_HEADER": "Bearer <your-token>"
      }
    }
  }
}
```

The missing space after `Authorization:` is on purpose: the space is in the variable, because some clients on Windows split arguments at spaces. For a server on another machine, replace `localhost` with its address and add `"--allow-http"` to `args`. The token then crosses your network unencrypted, so do this only on a network you trust.

**Tested where:** this bridge version connected to a local stub server and called a tool on Linux. It was not run from inside Claude Desktop.

Read-only mode and stub mode are set on the container, not here. See the [Docker guide](/mcp-unifi/install/docker/).

## .dxt bundle

The `.dxt` file on the [releases page](https://github.com/pete-builds/mcp-unifi/releases) is built for Linux x86_64 only and fails at startup on macOS. See the [.dxt guide](/mcp-unifi/install/dxt/).
