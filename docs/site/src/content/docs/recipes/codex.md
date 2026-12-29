---
draft: false
title: Codex
description: Configure the OpenAI Codex CLI to use mcp-unifi, from the command line or config.toml.
---

Codex reads MCP servers from `~/.codex/config.toml`, or from `.codex/config.toml` in a project you trust. The format below is from the [Codex MCP documentation](https://learn.chatgpt.com/docs/extend/mcp).

**Tested where:** Codex CLI 0.146.0 on Linux accepted both forms and listed the servers. A Codex session calling a tool was not run.

## Your network, read-only (stdio)

```toml
[mcp_servers.unifi]
command = "uvx"
args = ["--from", "git+https://github.com/pete-builds/mcp-unifi@v0.36.2", "mcp-unifi"]
startup_timeout_sec = 60

[mcp_servers.unifi.env]
MCP_TRANSPORT = "stdio"
STUB_MODE = "false"
MCP_UNIFI_READONLY = "true"
UNIFI_HOST = "192.168.1.1"
UNIFI_API_KEY = "<your-local-api-key>"
```

The longer `startup_timeout_sec` is for the first start, which builds the package. The Codex default is 10 seconds.

The same thing from the command line, without the timeout:

```bash
codex mcp add unifi \
  --env MCP_TRANSPORT=stdio \
  --env STUB_MODE=false \
  --env MCP_UNIFI_READONLY=true \
  --env UNIFI_HOST=192.168.1.1 \
  --env UNIFI_API_KEY=<your-local-api-key> \
  -- uvx --from git+https://github.com/pete-builds/mcp-unifi@v0.36.2 mcp-unifi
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

```toml
[mcp_servers.unifi]
url = "http://localhost:3714/mcp"
bearer_token_env_var = "MCP_UNIFI_TOKEN"
```

Codex reads the token from the environment variable you name, so the token is not in the file. The variable must be set where Codex starts.

## Check it

```bash
codex mcp list
```

This lists what is configured. It does not prove that the server answers: ask Codex to "list my UniFi devices".
