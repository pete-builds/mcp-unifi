# mcp-unifi

<!-- mcp-name: io.github.pete-builds/unifi -->

**Safety-first MCP server for self-hosted UniFi. Dry-run previews, JSONL audit log, composite rollback. Network + Protect + Access.**

[![CI](https://github.com/pete-builds/mcp-unifi/actions/workflows/ci.yml/badge.svg)](https://github.com/pete-builds/mcp-unifi/actions/workflows/ci.yml)
[![cosign](https://img.shields.io/badge/cosign-signed-blue)](https://pete-builds.github.io/mcp-unifi/guides/security/#supply-chain-provenance)
[![MCP](https://img.shields.io/badge/MCP-stdio%20%2B%20Streamable%20HTTP-brightgreen.svg)](https://modelcontextprotocol.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## Install in Claude

Paste this into Claude Desktop's config file, put in your gateway's address and API key, then fully quit and reopen Claude Desktop. It runs a pinned release through `uvx` (install [uv](https://docs.astral.sh/uv/) and git first), reads your own network, and cannot change anything on it.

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

- **Where the file is.** macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`. Windows: `%APPDATA%\Claude\claude_desktop_config.json`. If the file already has an `mcpServers` block, add the `unifi` entry inside it.
- **Where the API key comes from.** On the gateway: **Settings → Control Plane → Integrations → Create API Key**. The config file is plain text on disk, so keep it as private as the key.
- **`STUB_MODE` is `false` on purpose.** The server's default is a simulator that answers with made-up devices. To try it with no gateway, set it to `true` and leave out the host and key.
- **`MCP_UNIFI_READONLY` is `true` on purpose.** Every tool that would change your network is hidden and refused. Read [Before you allow writes](#before-you-allow-writes) before you remove that line.

The same thing for Claude Code:

```bash
claude mcp add --transport stdio --scope user unifi \
  --env MCP_TRANSPORT=stdio \
  --env STUB_MODE=false \
  --env MCP_UNIFI_READONLY=true \
  --env UNIFI_HOST=192.168.1.1 \
  --env UNIFI_API_KEY=<your-local-api-key> \
  -- uvx --from git+https://github.com/pete-builds/mcp-unifi@v0.37.0 mcp-unifi
```

Other clients: [Codex](https://pete-builds.github.io/mcp-unifi/recipes/codex/), [Cursor](https://pete-builds.github.io/mcp-unifi/recipes/cursor/), [Cline](https://pete-builds.github.io/mcp-unifi/recipes/cline/), [any other MCP client](https://pete-builds.github.io/mcp-unifi/recipes/generic/). Something not working? See [Troubleshooting](https://pete-builds.github.io/mcp-unifi/guides/troubleshooting/).

**What has been tested where.** The `uvx` route was tested on macOS (Apple silicon) in stub mode. Windows is not tested yet. The one-click `.dxt` bundle on the releases page is built for Linux x86_64 only and fails at startup on macOS; [details](https://pete-builds.github.io/mcp-unifi/install/dxt/).

## What it is

An [MCP server](https://modelcontextprotocol.io/) that lets an AI client read and, if you allow it, change a self-hosted UniFi site. It talks to your gateway's local API with a local API key. No Site Manager or cloud account is required.

- **Network** (on by default): devices, clients, VLANs, WLANs, firewall rules and zone policies, switch ports, port forwards, DHCP reservations, routing, event log, alarms, IDS/IPS detections, backup and drift checks.
- **Protect** (opt-in): cameras, motion and smart detections, snapshots, recording settings.
- **Access** (opt-in, read-only): doors, credentials, visitors, badge events.

One server can manage several controllers through the `controller` parameter. The [Tool Manifest](https://pete-builds.github.io/mcp-unifi/tools/) lists every tool and is generated from the code.

## Supported consoles

The server targets UniFi OS gateways running UniFi Network 9.x or newer. It has been run on real hardware by the maintainer (UCG-Fiber) and by users who reported results from a UDM SE, a UDM Pro and two UDM Pro Max. Other models have no report either way. The [Compatibility page](https://pete-builds.github.io/mcp-unifi/reference/compatibility/) separates what was run on hardware from what is covered only by tests, and lists the known limitations. Protect writes, Access and zone policy writes have no recorded run on real hardware.

On UniFi Network 11 every site uses the Zone-Based Firewall, so use the `*_firewall_policy` tools; the legacy rule tools refuse to write there. See [UniFi Network 11](https://pete-builds.github.io/mcp-unifi/guides/network-11/).

## Other ways to install

| Path | Use it when | Guide |
|---|---|---|
| `uvx` / `pipx` | One client on your own computer | [uvx](https://pete-builds.github.io/mcp-unifi/install/uvx/) |
| Docker | One long-running server, several clients | [Docker](https://pete-builds.github.io/mcp-unifi/install/docker/) |
| Helm | You already run Kubernetes | [Helm](https://pete-builds.github.io/mcp-unifi/install/helm/) |
| `.dxt` bundle | Claude Desktop on Linux x86_64 (not tried there yet) | [.dxt](https://pete-builds.github.io/mcp-unifi/install/dxt/) |

mcp-unifi is not published on PyPI. The PyPI package with this name is an unrelated project.

To try Docker with no hardware, start it in stub mode. The HTTP transport refuses to start without a bearer token:

```bash
export MCP_UNIFI_TOKEN=$(openssl rand -hex 32)
docker run -d --rm -p 3714:3714 \
  -e STUB_MODE=true \
  -e MCP_UNIFI_AUTH_TOKENS="$MCP_UNIFI_TOKEN" \
  --name mcp-unifi ghcr.io/pete-builds/mcp-unifi:latest

claude mcp add --transport http --scope user unifi http://localhost:3714/mcp \
  --header "Authorization: Bearer $MCP_UNIFI_TOKEN"
```

Then ask *"list my UniFi devices"*. You get three made-up devices. For your own gateway, follow the [Docker guide](https://pete-builds.github.io/mcp-unifi/install/docker/) and start with `MCP_UNIFI_READONLY=true`.

## Before you allow writes

- **By default nothing asks you first.** Deletes, `restore_config`, `set_guest_portal`, `set_mdns_services` and `start_firmware_update` wait for `confirm_destructive_action`, but the agent can call that itself. Other high and critical risk changes, such as a device restart or an opened port, run as soon as the agent calls them.
- **To be asked, set `MCP_UNIFI_APPROVAL=elicit`.** Every high or critical risk change then needs your yes through the MCP client, and a client that cannot ask is refused. No client has been confirmed to show that question to a person yet; [ADR 0014](docs/decisions/0014-high-and-critical-changes-are-approved-by-elicitation.md) records what was tested.
- **Preview first.** Every tool that changes configuration accepts `dry_run=True`, which returns the predicted change and writes nothing. Two tools have no preview: `trigger_speedtest` and `confirm_destructive_action`.
- **Multi-step tools try to undo their own steps when one fails.** The undo can fail too, and if a timeout leaves the outcome of a step unknown, nothing is undone. A failure can therefore leave something behind: the answer lists it.
- **Every tool call is written to an audit log** with secrets masked. `mcp-unifi-audit-verify` detects most edits to it, not all; the [audit guide](https://pete-builds.github.io/mcp-unifi/guides/dry-run-audit/#check-the-log-for-tampering) lists the gaps.
- **Limit each client** with module-scoped tokens or a [per-client policy file](https://pete-builds.github.io/mcp-unifi/guides/auth/#per-client-policy-file) (`MCP_UNIFI_POLICY_FILE`).

The [Security guide](https://pete-builds.github.io/mcp-unifi/guides/security/) has the threat model, risk tiers, read-only mode and image verification.

## Configuration


All config is read from environment variables (and `.env` when present). The most common:

| Variable | Default | Notes |
|---|---|---|
| `STUB_MODE` | `true` | `true` answers from a simulator with made-up devices; set `false` to use your gateway, which then requires real-mode controller config. |
| `UNIFI_HOST` | (empty) | Gateway IP or hostname. Required in real mode. |
| `UNIFI_API_KEY` | (empty) | Local API key. Required in real mode. |
| `MCP_UNIFI_READONLY` | `false` | When `true`, mutating tools are hidden and refused. See the [Security guide](https://pete-builds.github.io/mcp-unifi/guides/security/#read-only-mode). |
| `MCP_UNIFI_APPROVAL` | `token` | `token` keeps the preview and confirm handshake (ceremony, not consent). `elicit` (opt-in) asks the person before any high or critical risk change and refuses if they do not approve or the client cannot ask. See the [Security guide](https://pete-builds.github.io/mcp-unifi/guides/security/#approval-by-the-person). |
| `MCP_UNIFI_MODULES_ENABLED` | `network` | Set to `network,protect,access` to enable all three modules. |
| `MCP_UNIFI_CONTROLLERS_FILE` | (unset) | YAML file with named controllers for multi-site. |
| `MCP_UNIFI_OTEL_ENABLED` | `false` | Optional OpenTelemetry tracing, one span per tool call. Off by default and the SDK is not a dependency. See [Operations](docs/operations.md). |
| `UNIFI_API_KEY_FILE` | (unset) | Read the API key from a file (a Docker or Kubernetes secret mount) instead of `UNIFI_API_KEY`. Wins if both are set, and turns TLS verification on by default. |
| `UNIFI_ACCESS_API_KEY_FILE` | (unset) | File-backed form of `UNIFI_ACCESS_API_KEY`. |
| `UNIFI_OS_PASSWORD_FILE` | (unset) | File-backed form of `UNIFI_OS_PASSWORD`. |
| `MCP_UNIFI_AUTH_TOKEN_FILE` | (unset) | File holding one bearer token (or the full `MCP_UNIFI_AUTH_TOKENS` grammar). Adds to whatever `MCP_UNIFI_AUTH_TOKENS` defines. |
| `MCP_UNIFI_CLIENT_ID` | (unset) | Client name for the bare token in `MCP_UNIFI_AUTH_TOKEN_FILE`. |
| `UNIFI_PINNED_CERT` | (unset) | Path to the console's own certificate (PEM) from `mcp-unifi-pin-cert`. When set, that certificate is the only one the server will accept from this controller. |

Full env var reference and the multi-site YAML schema are in the [Configuration docs](https://pete-builds.github.io/mcp-unifi/reference/configuration/).

`UNIFI_API_KEY_FILE` also turns TLS verification on by default. A UniFi console's own certificate cannot pass ordinary verification, so verification is off by default; to close that gap, record the certificate with `mcp-unifi-pin-cert` and set `UNIFI_PINNED_CERT`, or `pinned_cert` in the controllers file. Steps: [Certificate pinning](https://pete-builds.github.io/mcp-unifi/reference/configuration/#certificate-pinning).

## Help and contributing

- [Troubleshooting](https://pete-builds.github.io/mcp-unifi/guides/troubleshooting/), by error message
- [Upgrade and roll back](https://pete-builds.github.io/mcp-unifi/guides/migration/)
- [Report a bug or a console that works](https://github.com/pete-builds/mcp-unifi/issues/new/choose)
- [Report a security problem privately](SECURITY.md)
- [Contributing](CONTRIBUTING.md), including development setup and the release procedure
- [Operating the server](docs/operations.md), [design decisions](docs/decisions/README.md), [changelog](CHANGELOG.md)

## License

[MIT](LICENSE).
