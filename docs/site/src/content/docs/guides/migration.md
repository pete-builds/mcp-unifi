---
draft: false
title: Upgrade and Roll Back
description: How to move to a new release, what to check first, and how to go back.
---

## Before you upgrade

1. Read the notes for **every** release between yours and the new one, on the [releases page](https://github.com/pete-builds/mcp-unifi/releases). Each one that changes behaviour has a "Behaviour changes to check before upgrading" list at the top. The project is below 1.0, so a minor release can change behaviour.
2. Write down the version you run now. You need it to roll back. `curl http://localhost:3714/health` shows it on HTTP; on stdio it is the tag in your `git+https://...@v` URL.
3. Keep your `.env`, controllers file and client config as they are. If you want a copy of the controller's configuration too, call `backup_config` and save the answer. It does not hold everything: the envelope's `not_included` field lists what is missing.

## Upgrade

| Install | What to change |
|---|---|
| `uvx` | The `@v...` tag in the client config or the `claude mcp add` command. Then fully restart the client. |
| `pipx` | `pipx install --force "git+https://github.com/pete-builds/mcp-unifi@<tag>"` |
| Docker Compose | The `image:` tag, then `docker compose pull && docker compose up -d` |
| Helm | `helm repo update`, then `helm upgrade` with your existing values |

Pin a version rather than `latest`, so you choose when to upgrade. Image tags have no `v`: `X.Y.Z` for the git tag `vX.Y.Z`.

## Check that it works

1. The version is the one you wanted (`/health`, or the tag in your config).
2. `list_devices` returns **your** devices. An answer that says the data is simulated means `STUB_MODE` is not `false`.
3. If you use read-only mode, tools such as `create_vlan` are not listed.
4. The audit log gets a line for each call. `/health` reports `"writable": true` for a file sink.

After a container restart the first call from an open client can fail with `Session not found`. Retry once, or reconnect the client.

## Roll back

Put the old version back in the same place and restart. The server keeps no database, so there is nothing to migrate back. Check three things:

- **Settings the old version does not know.** Do not assume an older release enforces a protection added later. `MCP_UNIFI_POLICY_FILE` and `MCP_UNIFI_APPROVAL` first shipped in 0.34.0, and `MCP_UNIFI_READONLY` in 0.21.0.
- **The audit log.** The file stays. Records written by a newer version can have fields the older version does not write.
- **Changes already made on the controller stay made.** Rolling back the server does not undo them.

If an upgrade broke something, please [open an issue](https://github.com/pete-builds/mcp-unifi/issues/new/choose) with both version numbers.

## Coming from an old release

These older changes still catch people:

- **0.7.0:** `delete_*` tools return a preview and a token. Nothing is deleted until `confirm_destructive_action`.
- **0.9.0:** the HTTP transport refuses to start without `MCP_UNIFI_AUTH_TOKENS`, and every client must send the token. See [Authentication](/mcp-unifi/guides/auth/).
- **0.30.0:** `list_events` and `list_alarms` return an object, not a bare list.
- **0.31.0:** the legacy firewall rule tools refuse on a Zone-Based Firewall site, which is every site on Network 11, and `restore_config` previews by default. See [UniFi Network 11](/mcp-unifi/guides/network-11/).
- **0.32.0:** every failure sets `isError: true`, which some client libraries raise as an exception.
- **0.33.0:** `list_devices` and `list_clients` return compact records unless you pass `compact=false`.
