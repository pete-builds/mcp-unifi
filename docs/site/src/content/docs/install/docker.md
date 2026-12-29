---
draft: false
title: Docker
description: Run mcp-unifi as a long-running container with Streamable HTTP transport.
---

The Docker image is the recommended install for homelab and multi-client setups. The server runs as a long-running process and answers MCP calls over Streamable HTTP on port `3714`. One container can serve Claude Desktop, Claude Code, Cursor, and Cline simultaneously.

## Quickstart (stub mode)

The HTTP transport is **secure by default**: it refuses to start without a bearer token. Mint one, pass it to the container, and use it on every MCP request. See the [Authentication guide](/mcp-unifi/guides/auth/) for the full model.

```bash
export MCP_UNIFI_TOKEN=$(openssl rand -hex 32)
docker run --rm -p 3714:3714 \
  -e STUB_MODE=true \
  -e MCP_UNIFI_AUTH_TOKENS="$MCP_UNIFI_TOKEN" \
  ghcr.io/pete-builds/mcp-unifi:latest
```

The server boots into stub mode, returns realistic mock data, and needs no UniFi hardware. Register it with any MCP client using `Authorization: Bearer $MCP_UNIFI_TOKEN` and start calling tools.

For throwaway local testing on loopback only, `-e MCP_UNIFI_AUTH_REQUIRED=false` skips auth entirely. **Never** use it on an interface reachable by anything else — every connected client gets admin-equivalent access to the controller.

## docker-compose

The repo ships two compose files. `docker-compose.yml` runs the published image from GHCR. `docker-compose.example.yml` builds the image from your local source. Both read their settings from a `.env` file that must exist before you start, so create it first and set a bearer token in it (`MCP_UNIFI_AUTH_TOKENS`, from `openssl rand -hex 32`), because the HTTP transport refuses to start without one:

```bash
cp .env.example .env
$EDITOR .env
```

To run the published image, start the default file:

```bash
docker compose up -d
```

To build from source, name the example file. This is the file shown below:

```bash
docker compose -f docker-compose.example.yml up --build
```

```yaml
x-logging: &default-logging
  driver: json-file
  options:
    max-size: "10m"
    max-file: "3"

services:
  mcp-unifi:
    build: .
    image: mcp-unifi:dev
    container_name: mcp-unifi
    restart: unless-stopped
    read_only: true
    tmpfs:
      - /tmp:size=16M
    ports:
      - "${MCP_PORT:-3714}:${MCP_PORT:-3714}"
    env_file:
      - .env
    environment:
      MCP_HOST: "0.0.0.0"
      MCP_PORT: "${MCP_PORT:-3714}"
      TZ: "${TZ:-UTC}"
      LOG_FORMAT: "text"
      MCP_UNIFI_AUDIT_SINK: "stdout"
    logging: *default-logging
    healthcheck:
      test: ["CMD", "python", "-m", "mcp_unifi.healthcheck"]
      interval: 30s
      timeout: 10s
      retries: 3
      start_period: 10s
    security_opt:
      - no-new-privileges:true
```

The example builds from local source, which is why it has a `build: .` key. `docker-compose.yml` already pulls a pinned `ghcr.io/pete-builds/mcp-unifi` image instead, so there is nothing to edit to use the published image: run that file.

The container runs as **UID 1000**, a system account with no login shell and no home directory, with a **read-only root filesystem** (`/tmp` is `tmpfs`) and `no-new-privileges`.

Because the root filesystem is read-only, the default audit file (`audit.jsonl` under `/app`) cannot be written, so both compose files set `MCP_UNIFI_AUDIT_SINK=stdout`. The audit log goes to the container log: read it with `docker compose logs mcp-unifi`. `/tmp` is scratch space, not where the audit log lives. To keep a file instead, set `MCP_UNIFI_AUDIT_SINK=file` and `MCP_UNIFI_AUDIT_PATH` to a path on a volume you mount writable for UID 1000.

`.env.example` sets `MCP_UNIFI_READONLY=true`, so a first install cannot change anything on the controller. (Copies made from 0.36.2 or earlier say `false`.) Mutating tools are then hidden from `tools/list` and refused on `tools/call`; reads are unaffected. Set it to `false` when you want changes made. Pair it with a read-only UniFi API key rather than treating either as sufficient alone — see the [Security guide](/mcp-unifi/guides/security/#read-only-mode).

## Verify

Open an MCP session to confirm that the server is up and accepts your token. Include the bearer token you minted above:

```bash
curl -sS -X POST http://localhost:3714/mcp \
  -H "Authorization: Bearer $MCP_UNIFI_TOKEN" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"curl","version":"1"}}}'
```

The answer names the server (`"serverInfo":{"name":"UniFi"`). A `401` means the token is wrong. Then ask your MCP client to list its tools: you should see the Network tools. Enabling `MCP_UNIFI_MODULES_ENABLED=network,protect` adds Protect; `network,protect,access` adds Access on top. The always-current per-module count is in the [Tool Manifest](/mcp-unifi/tools/).

## Switch to real mode

When you have a gateway and an API key, drop stub mode and add the gateway env vars. Keep the auth token: the HTTP transport needs it in both modes. Start read-only, so nothing can change your network while you try it:

```bash
docker run --rm -p 3714:3714 \
  -e STUB_MODE=false \
  -e UNIFI_HOST=192.168.1.1 \
  -e UNIFI_API_KEY=<your-local-api-key> \
  -e MCP_UNIFI_READONLY=true \
  -e MCP_UNIFI_AUTH_TOKENS="$MCP_UNIFI_TOKEN" \
  ghcr.io/pete-builds/mcp-unifi:latest
```

Get the API key from **Settings → Control Plane → Integrations → Create API Key** in the gateway UI. `UNIFI_HOST` is the address alone, with no port. Remove `MCP_UNIFI_READONLY=true` when you want changes made.

### Check the connection

`/health` says only that the server process is up. It never contacts the gateway, so a wrong API key still looks healthy. To check the gateway itself (in releases after 0.36.2), run the check command in the container. It uses the container's own settings, sends read requests only, and prints the fix under each line that needs one:

```bash
docker exec <container> python -m mcp_unifi.cli.check
```

```text
OK    read-only: on, so no tool can change the network
OK    reachable: port 443 answers
WARN  TLS: encrypted, but the certificate is not checked
      fix: record it with mcp-unifi-pin-cert and set UNIFI_PINNED_CERT (pinned_cert)
FAIL  API key: the gateway refused it (HTTP 401)
      fix: create a key under Settings, Control Plane, Integrations on the gateway and set UNIFI_API_KEY; a Site Manager (unifi.ui.com) key does not work here
```

It exits `0` when every check passed and `1` when one failed.

For multi-site setups (more than one controller), use the `MCP_UNIFI_CONTROLLERS_FILE` env var instead. See the [Multi-Site Setup guide](/mcp-unifi/guides/multi-site/).

## Enable Protect and Access

Protect and Access are opt-in modules. Add them to `MCP_UNIFI_MODULES_ENABLED`:

```bash
docker run --rm -p 3714:3714 \
  -e STUB_MODE=false \
  -e UNIFI_HOST=192.168.1.1 \
  -e UNIFI_API_KEY=<your-local-api-key> \
  -e MCP_UNIFI_READONLY=true \
  -e MCP_UNIFI_MODULES_ENABLED=network,protect,access \
  -e UNIFI_ACCESS_HOST=192.168.1.1 \
  -e UNIFI_ACCESS_API_KEY=<your-access-api-key> \
  -e MCP_UNIFI_AUTH_TOKENS="$MCP_UNIFI_TOKEN" \
  ghcr.io/pete-builds/mcp-unifi:latest
```

Access uses a separate API key generated on the Access controller's developer settings. See the [Protect Tools reference](/mcp-unifi/reference/protect/) and the [Access setup guide](/mcp-unifi/guides/access-setup/) for the full surface.

## Sessions do not survive a restart

Streamable HTTP sessions live in the server process. After a container restart every client still holding its old session id gets `404 Session not found` on the next call. Clients that reconnect on that status recover on their own; with `mcp-remote` 0.1.38 the first call after a restart times out and the second one reconnects. If a call fails right after a deploy, retry once before reading it as an outage.

## Verify the image signature

Published images are signed with [cosign](https://docs.sigstore.dev/cosign/signing/overview/) keyless OIDC. See the [Security Model guide](/mcp-unifi/guides/security/) for the verification command and SBOM download.
