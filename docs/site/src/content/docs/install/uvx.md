---
draft: false
title: uvx / pipx
description: Run mcp-unifi straight from the GitHub repo with no install footprint.
---

`uvx` (from [uv](https://docs.astral.sh/uv/)) is the fastest way to try mcp-unifi on a machine that already has Python tooling. With `MCP_TRANSPORT=stdio` set, the server runs over **stdio**, the transport Claude Desktop and Claude Code's stdio path spawn. Nothing is installed system-wide; `uvx` caches the package in its own directory.

You need [uv](https://docs.astral.sh/uv/) and git. You do not need Python: `uvx` downloads the version the server needs. Without git, `uvx` stops with `Git executable not found`; use the release archive in place of the git URL, `--from https://github.com/pete-builds/mcp-unifi/archive/refs/tags/<tag>.zip`.

## One-off run

The server's default transport is Streamable HTTP, which refuses to start without a bearer token. For a stdio run, set `MCP_TRANSPORT=stdio`:

```bash
MCP_TRANSPORT=stdio uvx --from git+https://github.com/pete-builds/mcp-unifi mcp-unifi
```

That command resolves the repo, builds a venv, installs the package, and starts the server on stdio. A stdio server waits for an MCP client on stdin, so in a terminal it sits silent until you press `Ctrl+C`. `STUB_MODE` defaults to `true`, so with no other settings it serves mock data.

To pin a release, append `@<tag>` to the git URL, where `<tag>` is a release tag from the [releases page](https://github.com/pete-builds/mcp-unifi/releases):

```bash
MCP_TRANSPORT=stdio uvx --from git+https://github.com/pete-builds/mcp-unifi@<tag> mcp-unifi
```

## Wire into Claude Code

Add it as a stdio MCP server in Claude Code (user scope):

```bash
claude mcp add --transport stdio --scope user unifi \
  --env MCP_TRANSPORT=stdio \
  -- uvx --from git+https://github.com/pete-builds/mcp-unifi mcp-unifi
```

`STUB_MODE` defaults to `true`, so that registration serves made-up sample data with no hardware. For your own network, pass the gateway env vars as well. This form is read-only and pinned to a release; drop `MCP_UNIFI_READONLY=true` when you want Claude to make changes. The audit path keeps the log in one place; without it, Claude Code starts the server in your project folder and `audit.jsonl` lands there:

```bash
claude mcp add --transport stdio --scope user unifi \
  --env MCP_TRANSPORT=stdio \
  --env STUB_MODE=false \
  --env MCP_UNIFI_READONLY=true \
  --env UNIFI_HOST=192.168.1.1 \
  --env UNIFI_API_KEY=<your-local-api-key> \
  --env MCP_UNIFI_AUDIT_PATH="$HOME/.mcp-unifi/audit.jsonl" \
  -- uvx --from git+https://github.com/pete-builds/mcp-unifi@v0.36.1 mcp-unifi
```

Leaving `STUB_MODE` out while setting a host and key still serves the simulator's data. From 0.29.0 the server then logs a warning at startup and every answer says the data is simulated; v0.28.0 says nothing.

**Tested where:** the `uvx` route was tested on macOS (Apple silicon) in stub mode. Not yet tested on Windows.

Verify with `claude mcp list`. The `unifi` entry should report `Connected`. That means the server started, not that the gateway accepted your key.

## Check the connection to your gateway

`mcp-unifi-check` (in releases after 0.36.1) reads the same settings as the server, asks the gateway for its version, and prints one line per check with the fix under each one that needs it. It sends read requests only and never prints the key. The first line reads the key without showing it or saving it in your shell history:

```bash
read -rs UNIFI_API_KEY && export UNIFI_API_KEY
STUB_MODE=false MCP_UNIFI_READONLY=true UNIFI_HOST=192.168.1.1 \
  uvx --from git+https://github.com/pete-builds/mcp-unifi mcp-unifi-check
```

It exits `0` when every check passed and `1` when one failed.

## pipx

`pipx` works too if you don't have `uv` installed:

```bash
pipx install git+https://github.com/pete-builds/mcp-unifi
MCP_TRANSPORT=stdio mcp-unifi
```

`pipx` installs the package globally for your user; remove it later with `pipx uninstall mcp-unifi`.

## Notes

- The `mcp-unifi` console script does not pick a transport for you. Unless `MCP_TRANSPORT=stdio` is set, it starts the Streamable HTTP transport and exits with `HTTP transport requires MCP_UNIFI_AUTH_TOKENS` when no token is configured. Every stdio command on this page therefore sets it. If you want Streamable HTTP, use the [Docker install](/mcp-unifi/install/docker/) instead.
- Multi-controller config via `MCP_UNIFI_CONTROLLERS_FILE` works the same as in Docker; point the env var at a YAML file the uvx process can read.
- The audit log path defaults to `audit.jsonl` in the folder the MCP client started the server in. A desktop app can start it in a folder it cannot write to (`/` on macOS), and then calls run but nothing is recorded; the server logs one error about it at startup. Set `MCP_UNIFI_AUDIT_PATH` to a full path.
