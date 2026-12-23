---
draft: false
title: Configuration
description: Full env var reference for mcp-unifi.
---

All configuration is read from environment variables (and a `.env` file when present, with three exceptions listed under [`.env` file](#env-file)). Pydantic validates values at startup; invalid config fails fast with a clear message.

## Mode toggle

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `STUB_MODE` | bool | `true` | no | `true` answers every tool from a built-in simulator with made-up devices. When `false`, real-mode controller config is required (either legacy env vars or `MCP_UNIFI_CONTROLLERS_FILE`). From 0.29.0, if that config is present while this is `true` (set, or left unset), the server logs a `SIMULATED DATA` warning at startup and appends a line to every tool result saying the data is simulated. |

## Legacy single-controller (auto-promoted)

These env vars cover the single-controller case. When set without `MCP_UNIFI_CONTROLLERS_FILE`, they auto-promote to a one-entry controller list named `default`. v0.4.x users keep working unchanged.

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `UNIFI_HOST` | string | `""` | real mode | Gateway IP or hostname (no scheme). |
| `UNIFI_API_KEY` | string | `""` | real mode | Local API key from **Settings → Control Plane → Integrations**. Or use `UNIFI_API_KEY_FILE` (below). |
| `UNIFI_PORT` | int (1-65535) | `443` | no | HTTPS port for the gateway. |
| `UNIFI_SITE` | string | `default` | no | Controller site identifier. Most setups have one site. |
| `UNIFI_VERIFY_SSL` | bool | `false` (`true` with `UNIFI_API_KEY_FILE` or `UNIFI_PINNED_CERT`) | no | Set `true` once the gateway has a real TLS certificate. Left unset, it is `false` for an inline key and `true` for a file-backed or pinned one; an explicit value always wins. |
| `UNIFI_PINNED_CERT` | path | (unset) | no | PEM certificate recorded by `mcp-unifi-pin-cert`. When set it is the only trust anchor for the controller; hostname matching is off because the pin is the identity; a mismatch fails every request. `UNIFI_VERIFY_SSL=false` alongside it is rejected at startup. See [Certificate pinning](#certificate-pinning). |
| `UNIFI_PROTECT_API` | enum (`internal`, `integration`) | `internal` | no | Protect API surface for legacy single-controller config. `integration` uses `/proxy/protect/integration/v1` for UniFi OS 5.x API keys; events and recordings are unavailable there. |
| `UNIFI_WRITE_API` | enum (`auto`, `private`) | `auto` | no | Network and WLAN write surface for legacy single-controller config. `auto` sends a create, update or delete through `/proxy/network/integration/v1` when the request maps onto it exactly (corporate networks; WPA2-personal, non-guest WLANs on the default AP group) and uses the private API for everything else, for a 4xx from the console, and on firmware without the route. A 5xx or timeout is never replayed on the other surface. `private` keeps every write on the private API. Tool inputs and outputs are identical either way. See [ADR 0008](https://github.com/pete-builds/mcp-unifi/blob/main/docs/decisions/0008-network-and-wlan-writes-use-the-integration-api.md). |

## Multi-controller

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `MCP_UNIFI_CONTROLLERS_FILE` | path | (unset) | no | YAML file listing named controllers. When set, the legacy `UNIFI_*` vars are ignored. See the [Multi-Site Setup guide](/mcp-unifi/guides/multi-site/) for the schema. |
| `MCP_UNIFI_DEFAULT_CONTROLLER` | string | (unset) | no | Which controller a tool call targets when it omits `controller` and none is literally named `default`. With exactly one controller configured it is chosen automatically; with several, set this or pass `controller=` on every call. There is deliberately no "first in the list" fallback. Must name a controller in the file or startup fails. |

In the YAML, each controller may set `protect_api: integration` and `write_api: private` independently.
The default `internal` preserves existing behavior. The mode is validated at
startup; it does not probe/fallback between APIs automatically.

## Module dispatcher

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `MCP_UNIFI_MODULES_ENABLED` | CSV string | `network` | no | Modules to load. Known values: `network`, `protect`, `access`. Unknown values fail startup with `UnknownModuleError`. Access requires `UNIFI_ACCESS_HOST` and `UNIFI_ACCESS_API_KEY` in real mode. |

## Access module (opt-in)

Only required when `MCP_UNIFI_MODULES_ENABLED` includes `access` and `STUB_MODE=false`. See the [Access setup guide](/mcp-unifi/guides/access-setup/).

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `UNIFI_ACCESS_HOST` | string | `""` | access + real mode | Access hub IP or hostname. Often the same as `UNIFI_HOST`. |
| `UNIFI_ACCESS_API_KEY` | string | `""` | access + real mode | Access API key. Separate from the Network API key; generated on the Access controller's developer settings. |
| `UNIFI_ACCESS_PORT` | int (1-65535) | `12445` | no | HTTPS port for the Access hub (the direct Access app port). |

## UniFi OS console session (optional)

The Network API key does not authenticate UniFi OS's own endpoints, so tools that read them, such as `get_console_firmware`, need a console login. Without these two variables those tools return a "not configured" error; every other tool works. Use a dedicated local console admin rather than your Ubiquiti SSO account. For the password, `UNIFI_OS_PASSWORD_FILE` (below) is the file-backed form.

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `UNIFI_OS_USERNAME` | string | `""` | no | UniFi OS console username. Promoted onto the `default` controller, like the other legacy `UNIFI_*` variables. The username is not a secret and has no file form. |
| `UNIFI_OS_PASSWORD` | string | `""` | no | UniFi OS console password. Or use `UNIFI_OS_PASSWORD_FILE`. |

## Transport

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `MCP_TRANSPORT` | enum (`stdio`, `streamable-http`) | `streamable-http` | no | `stdio` for Claude Desktop / `uvx` / `.dxt` installs; `streamable-http` for the long-running container. |
| `MCP_HOST` | string | `0.0.0.0` | no | Bind address (Streamable HTTP only). |
| `MCP_PORT` | int (1-65535) | `3714` | no | Listen port (Streamable HTTP only). |

## HTTP authentication

The Streamable HTTP transport is secure by default. See the [Authentication guide](/mcp-unifi/guides/auth/) for the full model.

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `MCP_UNIFI_AUTH_REQUIRED` | bool | `true` | no | When `true`, the HTTP transport refuses to start without tokens. Set to `false` only on a loopback-bound single-host deployment. With no tokens, a browser request from a page on a host name is refused unless that exact origin (scheme, host and port; no wildcard or trailing slash) is in `FASTMCP_HTTP_ALLOWED_ORIGINS`. Stdio transport ignores this. |
| `MCP_UNIFI_AUTH_TOKENS` | CSV string | `""` | HTTP + auth on | Comma-separated bearer tokens. Each entry is one of: a bare token (auto-assigned `client-N`), a `name:token` pair (recommended — name shows up in the audit log), or a `name:token:module1\|module2` triple to scope a client to specific modules. Pipe-separated because comma is the entry delimiter. Known modules: `network`, `protect`, `access`; `*` means all. |

## File-backed secrets (opt-in)

Every secret has a `_FILE` twin for Docker and Kubernetes secret mounts. The value form keeps working; the file form wins when both are set. A missing, empty or unreadable file fails startup with a message naming the field and the path, never the contents. In the controllers YAML the same fields are `api_key_file`, `access_api_key_file` and `os_password_file` per controller.

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `UNIFI_API_KEY_FILE` | path | (unset) | no | File containing the local API key. Wins over `UNIFI_API_KEY`. Also turns `UNIFI_VERIFY_SSL` on by default. |
| `UNIFI_ACCESS_API_KEY_FILE` | path | (unset) | no | File containing the Access API key. Wins over `UNIFI_ACCESS_API_KEY`. |
| `UNIFI_OS_PASSWORD_FILE` | path | (unset) | no | File containing the UniFi OS console password. Wins over `UNIFI_OS_PASSWORD`. The username is not a secret and has no file form. |
| `MCP_UNIFI_AUTH_TOKEN_FILE` | path | (unset) | no | File holding either one bare bearer token, named by `MCP_UNIFI_CLIENT_ID`, or the same comma-separated grammar as `MCP_UNIFI_AUTH_TOKENS`. Its entries are added alongside `MCP_UNIFI_AUTH_TOKENS`; the two combine. Ignored on stdio. |
| `MCP_UNIFI_CLIENT_ID` | string | `""` | no | Client name for a bare token in `MCP_UNIFI_AUTH_TOKEN_FILE`, as `name:token` names one inline. Requires the file; rejected when the file already carries names. |

On every boot the server logs one warning per controller still on the value-supplied shape or running with TLS verification off, and one when HTTP bearer tokens come from `MCP_UNIFI_AUTH_TOKENS`. Nothing is refused. The warning is step one of the dated path in [ADR 0007](https://github.com/pete-builds/mcp-unifi/blob/main/docs/decisions/0007-hardening-is-opt-in-unless-the-hole-has-no-legitimate-configuration.md): opt-in, then warn for a release, then flip at a major.

## Certificate pinning

A UniFi console's self-signed certificate names `unifi.local`, `localhost` and the loopback addresses, never the LAN address the server dials, so standard verification cannot succeed against it. Pinning records that certificate and makes it the controller's only trust anchor: chain verification is required, the system trust store is not consulted, and hostname matching is off because the certificate itself is the identity.

1. `mcp-unifi-pin-cert <host> --out <path>` connects without verification, prints the certificate's SHA-256 fingerprint, and writes it as PEM. It refuses to overwrite an existing file without `--force`, and with `--expect-fingerprint <sha256>` it writes only if the presented certificate matches what you read off the console. To read it there, over a channel the pin does not depend on: `ssh root@<host> 'openssl x509 -in /data/unifi-core/config/unifi-core.crt -noout -fingerprint -sha256'` (the path UniFi OS keeps its serving certificate at). The UniFi web UI does not display a fingerprint. Exit `1` means refused, `2` means the console could not be reached; nothing is written on either.
2. Set `pinned_cert: <path>` on the controller (YAML) or `UNIFI_PINNED_CERT` (env). `verify_ssl` turns on; setting it to `false` alongside a pin is rejected at startup as a contradiction. A pin that is missing, empty, not a certificate, or a bundle of more than one certificate fails startup naming the controller. After every handshake the certificate the console presented is compared byte for byte against the pin, so a pin that happens to be CA-capable cannot vouch for anything it signed.
3. Rotation: a firmware update can regenerate the console certificate. Every request then fails with a message naming the re-pin command. Check the new fingerprint on the console and re-run step 1 with `--force`. Do not lower `verify_ssl` to get past it: the same failure is what an interception looks like.

The pin covers the Network, Protect and console-session clients on that host. The Access hub is a separate host and keeps the `verify_ssl` flag. The server never fetches and trusts a certificate on its own; the startup line reports each controller's `pinned_cert` path and fingerprint so you can confirm which one loaded.

## Read-only mode

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `MCP_UNIFI_READONLY` | bool | `false` | no | When `true`, every tool that changes state is hidden from `tools/list` and refused on `tools/call`. Applies to both transports. Refusals come back as the standard `{"error": ..., "stub_mode": ...}` envelope, so callers need no new error handling. See the [Security guide](/mcp-unifi/guides/security/#read-only-mode). |
| `MCP_UNIFI_APPROVAL` | `elicit` or `token` | `token` | no | How a high or critical risk change is approved. `token` keeps the preview and `confirm_destructive_action` handshake; the same agent can complete it alone, so it is ceremony, not consent; the server says so in one INFO line at startup. `elicit` (opt-in) asks the person through the MCP client (elicitation) before the change runs, and refuses on decline, cancel, timeout, or a client that cannot ask. See the [Security guide](/mcp-unifi/guides/security/#approval-by-the-person). |

Read-only mode is defense in depth on top of a read-only UniFi API key, not a
replacement for one. The key decides what the controller will accept; this
setting decides what the server is willing to attempt.

Classification is per tool and explicit: each tool declares `mutates=True` or
`mutates=False` at registration, and the server refuses to start if any
registered tool has not declared one. It is not inferred from tool names —
twelve mutating tools (`confirm_destructive_action`, `restore_config`,
`block_client`, `restart_device`, `locate_device`, `trigger_speedtest`, and
others) carry no `create_`/`update_`/`delete_`/`set_` prefix, so a name-based
gate would leave them callable.

## Per-client policy (opt-in)

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `MCP_UNIFI_POLICY_FILE` | path | (unset) | no | YAML file of per-client rules: which controllers each client may target (`controllers`), the highest risk tier it may call (`max_risk`), and tool `allow` and `deny` lists. Unset means no policy layer. Applies to both transports: on stdio, and on HTTP with auth off, only the `default` entry can apply. A file that is missing, unreadable, malformed, or names an unknown tool, controller, tier or (with auth on) client id fails startup with a message naming the file and the position of the problem, never a value from it. See the [Authentication guide](/mcp-unifi/guides/auth/#per-client-policy-file). |

Refusals look exactly like scope refusals to the caller and are audited with `denied_by: "policy"`.
The rules, their order, and why every field only narrows are in
[ADR 0015](https://github.com/pete-builds/mcp-unifi/blob/main/docs/decisions/0015-per-client-policy-file.md).

## Response shape

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `MCP_UNIFI_COMPACT_RESPONSES` | bool | `false` | no | When `true`, a client that negotiated MCP `2025-06-18` or later gets a one-line summary as the text block and the data in `structuredContent` only. Saves tokens on a host that feeds `structuredContent` to the model. Leave `false` for Claude Desktop and any host that shows the model only the text block. |
| `MCP_UNIFI_FORCE_FULL_TEXT_RESPONSES` | bool | `false` | no | When `true`, every client gets the tool's JSON text and no parsed `structuredContent`, whatever it negotiated. Wins over compact mode. The unprefixed `FORCE_FULL_TEXT_RESPONSES` from 0.19.0 still works. |

Every tool returns JSON. By default that JSON is always the text block of the
result, so any host can read it. A client that negotiated MCP `2025-06-18` or
later also receives the same payload parsed, as `structuredContent` (a list is
wrapped as `{"result": [...]}`, because the protocol requires an object).

Compact mode trades that guarantee for tokens. The server cannot tell from the
handshake whether a host passes `structuredContent` to the model: the
negotiated revision describes the client library, not what the host does with
the result. On a host that passes only the text block, compact mode leaves the
model with a record count and no records. That was the default from 0.19.0
through 0.27.0; it is opt-in from 0.28.0.

### Error contract

Every failure a tool reports, and every call a control refuses, comes back the
same way, whatever MCP revision the client negotiated and whatever the two
settings above say:

1. **One envelope.** The text block is a JSON object with a string `error` and
   a boolean `stub_mode`, for example
   `{"error": "Unknown controller 'nope'. Available: default.", "stub_mode": true}`.
   Some failures add keys beside them (`partial` and `rolled_back` when a
   composite tool undoes its own steps). A client on `2025-06-18` or later
   also gets the same object as `structuredContent`, except under
   `MCP_UNIFI_FORCE_FULL_TEXT_RESPONSES=true`, where `structuredContent` is the
   framework's `{"result": "<the envelope as JSON text>"}` wrapper and the text
   block is the one to read. Compact mode never summarises an error: the text
   block is the envelope.
2. **`isError` is `true`.** A client or agent that checks `isError` sees every
   failed call as failed. Before this was guaranteed, tool failures and
   read-only refusals came back with `isError: false`.
3. **A refusal looks like any other error.** A read-only refusal and a
   per-client scope denial use the same envelope and the same flag. A scope
   denial says only `Tool '<name>' is not available to this client.`, the same
   words for a tool outside the caller's scope and for a name that does not
   exist, so a scoped client cannot map the tools it cannot see. Which control
   refused a call is recorded only in the audit log's `denied_by` field
   ([Audit log](/mcp-unifi/guides/dry-run-audit/#refused-calls)).

A successful result is never flagged because some field inside it is called
`error`: per-item errors in `update_clients`, `firewall_policies_error` in
`audit_open_ports`, and probe errors in `get_console_health` are partial
results, not failures. Only the top-level envelope above is an error, and only
when `error` holds some text: an empty or whitespace-only `error` string is not
treated as an error envelope. No tool in this server produces one.

Two kinds of failure come from the MCP framework rather than this server and
keep its shape, plain text with `isError: true`: an argument that fails the
tool's input schema, and an unexpected crash inside a tool.

## Logging

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `LOG_LEVEL` | enum | `INFO` | no | One of `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. |
| `LOG_FORMAT` | enum (`json`, `text`) | `json` | no | `json` for production, `text` for local dev. Logs go to stderr (stdout is reserved for stdio JSON-RPC framing). |

## Audit log

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `MCP_UNIFI_AUDIT_SINK` | enum | `file` | no | One of `file`, `stdout`, `syslog`. |
| `MCP_UNIFI_AUDIT_PATH` | path | `audit.jsonl` | no | File path when `SINK=file`. Relative paths resolve from the process CWD. |
| `MCP_UNIFI_AUDIT_SYSLOG_ADDRESS` | string | `/dev/log` | no | Socket path or `host:port` when `SINK=syslog`. |

See the [Dry-Run & Audit Log guide](/mcp-unifi/guides/dry-run-audit/) for the JSONL record schema and `mcp-unifi-replay` usage.

## Tracing (optional)

One OpenTelemetry span per tool call. Off by default, and the OpenTelemetry SDK is not installed by default; see [Operating mcp-unifi](https://github.com/pete-builds/mcp-unifi/blob/main/docs/operations.md#2-turning-tracing-on) for how to turn it on and what a span carries.

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `MCP_UNIFI_OTEL_ENABLED` | bool | unset (off) | no | `true`, `1`, `yes` or `on` enables tracing. Read straight from the environment, not from `.env`. |
| `MCP_UNIFI_OTEL_SERVICE_NAME` | string | `mcp-unifi` | no | Name passed to the tracer. |

## IoT defaults

These shape the subnet and DHCP range that `create_iot_network` synthesizes when callers don't specify them.

| Variable | Type | Default | Required | Notes |
|---|---|---|---|---|
| `IOT_SUBNET_TEMPLATE` | string | `10.0.{vlan_id}.0/24` | no | Subnet template. Must contain the literal `{vlan_id}` placeholder. |
| `IOT_DHCP_START_OFFSET` | int (2-254) | `100` | no | First DHCP lease offset within the IoT /24. |
| `IOT_DHCP_STOP_OFFSET` | int (2-254) | `200` | no | Last DHCP lease offset. Must be greater than `IOT_DHCP_START_OFFSET`. |

## Validation behavior

- Pydantic validates types and ranges at startup.
- Invalid values fail with a clear message that names the field.
- Real mode with no controller config (no `MCP_UNIFI_CONTROLLERS_FILE`, no legacy `UNIFI_HOST` + `UNIFI_API_KEY`) is a hard error.
- Duplicate controller names in the YAML are rejected.
- An unknown `MCP_UNIFI_AUDIT_SINK`, or the `stdout` sink on the stdio transport, stops startup. A `file` sink that cannot be written logs an ERROR and shows in `/health`, but does not stop startup.
- Use the `MCP_UNIFI_`-prefixed names in this page. Several settings are also read from the same name without the prefix (`READONLY`, `AUTH_REQUIRED`, `CLIENT_ID` and so on). That was never documented, it still works in this release, and the server logs a warning naming the variable to set instead. The unprefixed names will stop being read in a later release.
- `IOT_DHCP_STOP_OFFSET <= IOT_DHCP_START_OFFSET` is rejected.
- `IOT_SUBNET_TEMPLATE` without the `{vlan_id}` placeholder is rejected.

## `.env` file

The server reads `.env` from the process CWD if present. Values in the actual environment override `.env`. The repo's `.env.example` is a good starting template.

Three groups of variables are read from the process environment only, and a `.env` file does not set them: `MCP_UNIFI_MODULES_ENABLED`, the `MCP_UNIFI_AUDIT_*` variables, and the `MCP_UNIFI_OTEL_*` variables. Export them in the shell, the service unit, `docker run -e` or the compose `environment:` block. The `mcp-unifi-healthcheck` command likewise reads `MCP_PORT` from the process environment only.

## Inspecting the resolved config

On startup, the server logs a `safe_repr()` of its resolved config. Per-controller `api_key` values are never included; each controller gets an `api_key_set: true/false` boolean instead, plus the path of any `*_file` secret it loaded (the path, never the contents). Grep startup logs for `safe_repr` to confirm what the server actually loaded.
