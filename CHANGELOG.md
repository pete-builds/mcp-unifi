# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Status LEDs and Etherlighting.** `set_device_led` sets a device's LED state, color and brightness. `set_etherlighting` sets a switch's port light mode, behavior and brightness. `get_etherlighting_colors` and `set_etherlighting_colors` read and change the site's colors per link speed and per network. Settings left out keep their value. A switch without Etherlighting is refused, and an LED setting the device never reported comes back with a note, because the model may lack that light. Run on a UDM-SE with Network 11.1.65: each change was stored, read back and restored.
- **Touchscreens.** `set_device_screen` sets one switch's screen brightness, idle timeout, night mode hours and rotation, or returns it to the site defaults. `set_screen_defaults` sets those defaults and turns the screens or their touch input on or off.
- **A page that shows which UniFi settings the server can read and change, and which it cannot (#240).** Settings Coverage in the docs lists them area by area with the tool for each. A test compares the page with the tools and with the arguments of every tool that changes something; the page says what it does not check.

### Changed

- Examples in the docs and the tool descriptions use documentation values.

## [0.37.1] - 2027-01-02

> **Clearer audit records and approval questions.** Tested against the simulator and mocked controllers, not on a real console.
>
> **Behaviour changes to check before upgrading:**
> - A call with an argument the audit log cannot hold is now refused before it runs.
> - Tool answers hold `null` where they could hold `NaN` or `Infinity`.
> - With `MCP_UNIFI_APPROVAL=elicit`, 19 high and critical tools make at least one extra read before they ask.

### Changed

- **An approval question names the record an update changes (#368).** With `MCP_UNIFI_APPROVAL=elicit`, `update_vlan`, `update_wlan`, `update_firewall_rule` and 16 other high and critical tools showed only an id. The server now reads the record first and shows its name and a few more fields. If it cannot be found, or the controller does not answer within 10 seconds, the question says so. This costs at least one read before the question.
- **A yes to `update_firewall_policy` covers only the policy that was shown (#368).** The tool also takes a name. If that name belongs to another policy by the time the person answers, nothing changes and the call is refused. With `MCP_UNIFI_APPROVAL=elicit`, a name that does not match exactly one policy is refused before anyone is asked. On a site without zone policies, or with `write_api=private`, the refusal says so and what to use instead.
- **Arguments that cannot be recorded are refused (#372).** A call is refused before the tool runs when a value is nested more than 256 levels deep, is a number too long to write, or is `NaN` or `Infinity`. The audit log records the refusal with `denied_by: "schema"` and keeps the other arguments. `restore_config` refuses a backup that holds such a value as it reads it, before any preview.

### Fixed

- **A restore too big to approve now says what to do (#368).** The refusal said to use smaller steps, which a restore cannot do. It now says to make some of the changes with their own tools first, or to run that restore in token mode.
- **Setting the clock back no longer gives a question or a preview token more time (#368).** Both end after 5 minutes, also when the computer was asleep in between. If the clock is set forward past that time, ask or preview again. Once the server has recorded that a question ended, or tried to, correcting the clock does not open it again.
- **An audit record always names what a call was about (#372).** When one argument was too long or too deeply nested for the log, the record left out all of them, the id of the changed object included. Now only that argument is cut or left out, and an object that is too long keeps its short fields.
- **Every line of the audit log, every log line and every tool answer is strict JSON (#372).** A number that is not finite was written as `NaN` or `Infinity`, which many JSON parsers reject. A tool answer now holds `null` there. Audit files written by older versions still verify.
- With `MCP_UNIFI_APPROVAL=elicit`, the approval gate itself refuses a tool name it does not know instead of passing it on (#372). The error is the same.
- **A cancelled recorder of unanswered approval questions starts again by itself (#292).** With `MCP_UNIFI_APPROVAL=elicit`, a background task writes an audit record for each question nobody answers. If that task was cancelled while the server kept running, the records waited until the next tool call. It now tries again after 30 seconds.

## [0.37.0] - 2026-12-29

> **A reliability release.** A failed read no longer looks like "nothing there", a change that was cut off finishes or rolls back, and secrets nobody has listed yet are hidden. Tested against the simulator and mocked controllers; only read calls and secret hiding have been checked on a real console, with 0.36.2.
>
> **Behaviour changes to check before upgrading:**
> - Some reads that answered with an empty list or "off" now return an error, because the server did not get a usable answer.
> - Any field whose name starts with `x_` is hidden unless it is known to be public. A network restored from a backup with an unlisted `x_` field comes back disabled, with a warning.
> - `.env.example` sets `MCP_UNIFI_READONLY=true`. The server's own default is still `false`, so an existing setup does not change.
> - The Claude Desktop bundle writes its audit log to a new place.
> - The startup log line names three fields differently.

### Security

- **A secret field that is not on the list yet is hidden too (#353).** The leaks fixed in 0.36.2 came from field names missing from a list. Now every field whose name starts with `x_`, the controller's mark for a secret, is hidden unless it is known to be public, and text that holds a private or pre-shared key is hidden in any field except `name`, `note` and `description`. Such a hidden value cannot be written back.
- **An API key that contains a line break is no longer quoted in tool errors (#344).** It is set aside at startup, and the warning and the tool error name the setting only.
- **The Claude Desktop bundle ships the same locked dependencies as the image (#349).** It was built from the newest versions on release day. The workflows that build and publish a release also pin every GitHub Action by commit SHA, and check `mcp-publisher` against a fixed SHA-256 (#339, #349).
- **The documented `cosign` check accepts only this project's release workflow (#349).** The old pattern also matched other repositories of the same owner. The security guide now also shows how to check the image with `gh attestation verify`.

### Added

- **`mcp-unifi-check` tests the connection to your gateway (#344).** For each controller it checks reachability, TLS, the API key, the site and the Network version, with read requests only, and prints the fix for each failure. In the container: `python -m mcp_unifi.cli.check`.
- **Startup warnings for settings that cannot work (#344):** a port or path in a host, a misspelled `MCP_UNIFI_*` or `UNIFI_*` variable, an unknown field in the controllers file, and the Access module without a hub.
- **Record a console for the tests (#348).** `scripts/probe_integration_api.py --capture --console MODEL` prints a sanitised, read-only recording that can be added to the test suite. See `docs/compatibility-testing.md`.

### Changed

- The Claude Desktop bundle writes its audit log to `~/.mcp-unifi/audit.jsonl` instead of the folder Claude Desktop starts it in (#345). Your old log is not moved: it stays in the old folder, and the new file starts a new chain. To check both, run `mcp-unifi-audit-verify` with the old file first and the new file second (it comes with a `pipx` or `uvx` install, not with the bundle).
- `https://`, a trailing slash and surrounding whitespace are removed from a controller's host, and surrounding whitespace from API keys (#344).
- Most configuration errors at startup print their message without a traceback (#344).
- The FastMCP banner, and the pypi.org version check it made on every start, are off (#344). Set `FASTMCP_SHOW_SERVER_BANNER=true` to bring them back.
- The startup log line reports `key_set`, `access_key_set` and `os_pass_set` in place of `api_key_set`, `access_api_key_set` and `os_password_set`, whose values the log always hid (#344).
- `.env.example` sets `MCP_UNIFI_READONLY=true` for new installs (#344).
- **Documentation corrected against the code (#340).** The README is half as long. New pages: Compatibility, Troubleshooting, Codex, and any MCP client. The Claude Desktop and Cline HTTP instructions did not work and are replaced. Claims that every changing tool has a dry run, or that a person approves high risk changes by default, are corrected.
- **Issue forms ask for what bugs depend on (#343):** the console model, UniFi OS and Network versions and the MCP client. A new form collects results from consoles the project has not been run on.

### Fixed

Reads that gave a wrong answer (#347):

- Network and Protect list reads return an error, not an empty or wrong result, when the reply is not a list.
- `list_motion_events` and `list_smart_detections` no longer answer `[]` when only the newest 1,000 events were checked and none matched.
- `list_doorbell_messages` says when the Protect API does not mark doorbells, instead of listing none.
- An unreadable Integration API site list no longer counts as a site without zones.
- `get_gateway_stats` works on a UXG gateway (#341).
- `diagnose_site` names `start_firmware_update` instead of saying there is no upgrade tool.

Changes that were left half done or misreported (#341):

- A client timeout or cancel in the middle of a composite tool, `restore_config` or `provision_camera` no longer leaves the change half applied. It finishes or rolls back.
- Parallel changes to switch ports, AP radios or honeypots on one controller no longer overwrite each other.
- Protect settings that the camera record does not show are reported as not confirmed instead of applied.
- `set_threat_management` and `set_teleport_enabled` no longer report "off" after a successful change with an empty reply (#347).
- More uncertain writes are reported as "outcome unknown": a Protect 502 or 504, a success status with a non-JSON body, and an Integration API create that returns no id.
- An Integration API update that landed is no longer reported as failed or "not found" when the read after it fails.
- `rollback_complete` is false when a created record came back without an id.
- `restore_config` deletes or names a network or WLAN that it created but could not read back.
- `provision_camera` no longer says "restored" for a setting that had no earlier value.

Audit log and approval:

- **One audit record that cannot be written no longer holds up the others (#292, #337).** With `MCP_UNIFI_APPROVAL=elicit`, each approval question nobody answers is recorded in the audit log. If one of those records failed every time, the server kept retrying it first and never wrote the rest. A failed record now goes to the back of the line, so the others are written on the next try, 30 seconds later.
- **A full disk no longer hides the first audit record written after it (#339).** The record starts on its own line instead of joining the cut-off one.
- **The syslog audit sink reports records it could not send (#339).** With no socket, as in the container image, every record was lost and still counted as written. The documented `host:port` address now works, over UDP.
- **The approval prompt names the settings the agent left out (#339)** (`MCP_UNIFI_APPROVAL=elicit`), with the default the tool uses, such as `src="any"` on a port forward. For a new firewall rule or policy, it also names each match field with no limit, such as the source address.

### Dependencies

- Lockfiles recompiled: anyio 4.17.0.

### Internal

- CI fails when a change removes, renames or narrows a released tool or parameter (#350).
- Tests compare the simulator with the real client (#346).
- Agent evals end as passed, failed, incomplete, unconfigured or skipped, so an unconfigured weekly run no longer looks like a pass. Six multi-step classes and spending caps are new (#342). No live model run has been made yet.

## [0.36.2] - 2026-12-29

> **Upgrade if your controller has a VPN client network, a Dynamic DNS entry with a custom URL, a WEP WLAN, a remote syslog key, or a shared Protect camera.** Then replace those secrets and look for old copies: see advisory [GHSA-4m28-37x9-jf5x](https://github.com/pete-builds/mcp-unifi/security/advisories/GHSA-4m28-37x9-jf5x).

### Security

- **Some secrets were returned in clear.** Tool responses and the audit log hid most keys, but not these: the config file of an OpenVPN or WireGuard client network (it can hold the private key), a WEP key, a device's remote syslog key, the public share link of a Protect camera, and a secret inside a custom Dynamic DNS update URL. They are now hidden. Old audit logs and saved backups can still hold them.
- **A Dynamic DNS `server` now shows only its host**, for example `ddns.example.net/[REDACTED]`. A value with no well-formed host, or one that contains `@`, is hidden whole.
- **A hidden value can no longer be written back as the real one.** An agent that read `[REDACTED]` and sent it back could set it as the Dynamic DNS password, WiFi passphrase or VPN key. The Dynamic DNS, WLAN and VLAN tools and the IoT and guest network tools now refuse the marker.
- `restore_config` restores a network or WLAN whose secret was hidden as disabled, as before. This now includes VPN client networks and WEP WLANs.

### Dependencies

- fastmcp 4.2.10, mcp 2.4.0, uvicorn 0.58.0, pyyaml 6.0.5, python-multipart 0.0.37.
- Lockfiles recompiled: annotated-types 0.9.0, caio 1.0.1, httpcore2 2.18.4, httpx2 2.18.4, sse-starlette 5.0.0, uncalled-for 0.8.0.

## [0.36.1] - 2026-12-24

> **If you use `MCP_UNIFI_APPROVAL=elicit`, upgrade.** The approval prompt now shows the passphrase or password you are approving. The default `token` mode has no prompt. `audit_open_ports` counts port forwards correctly on Network 11 in both modes.

### Security

- **The approval prompt shows the passphrase you are approving (#328).** With `MCP_UNIFI_APPROVAL=elicit`, the prompt masked every secret, so it looked the same whichever WiFi passphrase or provider password the agent sent. A misled agent could get a key of someone else's choosing approved. The prompt now shows each secret the agent sent, including those in a `restore_config` backup, and says the agent chose them. Secrets read from the controller stay masked, and the audit log masks both. The default `token` mode has no prompt and is unchanged.

### Fixed

- **`audit_open_ports` recognises port-forward policies on Network 11 (#327).** The controller copies each port forward into a firewall policy. On Network 11 the policy's `origin_id` matches no field of the forward, so every forward was counted twice and `port_forward_mirror_policies` was 0. Without an id match, a policy is now tagged when it opens the same host, port, protocol and sources as an active forward. One that opens more, or that a disabled forward could own, is still reported as a finding.

### Dependencies

- Lockfiles recompiled: cyclopts 5.10.0, httpcore2 2.18.2, httpx2 2.18.2, rpds-py 2026.12.2.

## [0.36.0] - 2026-12-23

> **A hardening release.** Tighter limits on what one call can make the server do or write, an audit log that records every call it should, stricter startup checks, and truthful reports when the outcome of a write is unknown.
>
> **Behaviour changes to check before upgrading:**
> - The audit log cuts very long values, and no longer keeps very large results whole.
> - Changes are refused while the audit sink is stalled (#292).
> - A token list entry holding a line break, or a space in its token, refuses startup.
> - With no tokens configured, a browser page on a host name is refused unless its origin is listed in `FASTMCP_HTTP_ALLOWED_ORIGINS`.
> - A call that returns an error is now recorded as a failure.

### Changed

- **Audit records say when a call failed.** A tool that returns the error envelope (the controller rejected the request, a composite step failed, an id was not found) is now recorded with `success: false` and the envelope's message in `error`, and its trace span with `mcp.tool.outcome: "error"`, matching the result's `isError`. Before, it was recorded `success: true` because the tool body returned, so a rejected write read as a successful one. The envelope is still kept in `result`. `denied_by` is unchanged: still empty for a call that was made. If you count failures from the audit log, expect more of them.
- **Tool descriptions cost a third less.** With the default Network module, `tools/list` drops from 198,795 to 147,504 bytes (descriptions 98,058 to 58,514). Every description keeps what an agent needs to act safely: whether the tool changes anything, what `dry_run` does and its default, the token or elicit approval step, rollback, refusals and data-loss warnings, and the return shape. Repetition, history and implementation notes are gone; the full `restore_config` plan rules moved to a new Backup and Restore guide on the docs site. Tool names, parameter names, types, defaults and bounds, and annotations are unchanged (parameter descriptions were trimmed too), and every tool's first line is the same. `scripts/measure_tool_surface.py` reports the cost; `tests/test_tool_descriptions.py` now caps description length.
- **FastMCP internals live in one module.** The two private FastMCP functions the approval gate validates arguments with, and the private registry the module loader reads to tag tools, are now used only through `src/mcp_unifi/_fastmcp_compat.py`. A FastMCP upgrade that removes one stops the test run at import, naming the compat module's import line; `tests/test_fastmcp_compat.py` also pins how each is called and fails any other module that starts reaching into FastMCP privately. No behaviour change.

### Fixed

- **Tighter bounds on two inputs.** `audit_network_drift` now refuses a spec that expands far beyond its own size through anchors and aliases (modest anchor use still works), or is nested too deeply to read. Cleaning many dictionary keys that reduce to the same text now takes time in proportion to their number.
- **The audit log records every call it should, in a bounded size.** A call whose arguments or result are nested very deeply, or hold a number too long to write, is recorded with a note in place of the value. A string longer than 16 KiB is cut, with its length and SHA-256, and `args` or `result` over 256 KiB is replaced by a note with its size and SHA-256. `mcp-unifi-replay` skips a record whose arguments were cut or left out. A call cancelled while an approval prompt is open (`MCP_UNIFI_APPROVAL=elicit`) is now recorded, and its queued action is dropped. **Behaviour change:** very large read results are no longer kept whole in the audit log.
- **Stricter checks at startup and on an open server.** A token list error no longer quotes any of the configured text, and an entry holding a line break, or a space in its token, is refused (entries are separated by commas). With no tokens configured (`MCP_UNIFI_AUTH_REQUIRED=false`), a browser request from a page on a host name is refused unless the origin is listed in `FASTMCP_HTTP_ALLOWED_ORIGINS`; pages on `localhost` or an IP address, and clients that send no `Origin`, are unaffected. The approval prompt now says that a target's name is only a label.
- **A hung audit sink no longer hangs the server (#292).** A write to the audit sink that never returned (an audit file on a hung NFS mount) held a lock that every later audited call waited on, forever. A change a write tool made had already reached the controller by then, so its caller saw a hang after the fact and could retry it. Now one writer task writes records in the order they were made and is never cancelled, so the hash chain keeps its order. Each call waits at most 10 seconds for its own record, then carries on while the record stays queued. Once a write has run past that bound the audit log counts as stalled: calls stop waiting on it, and tools that change state are refused before they reach the controller, with the same error envelope as the read-only gate and `denied_by: "audit"`. The same refusal applies once 900 records or about 29 MiB are waiting. The check runs last, beside the tool, so with `MCP_UNIFI_APPROVAL=elicit` a person can approve a change that is then refused this way; the record names the audit log, not the approval. Read tools keep working. At most 1000 records or 32 MiB wait (a camera snapshot record can be megabytes); past that a record is dropped and left as a gap that `mcp-unifi-audit-verify` reports. On shutdown the server and `mcp-unifi-replay` write what is still queued, unless a write hangs. `/health` reports `audit.stalled`, `audit.backlog`, `audit.backlog_bytes` and `audit.dropped`. A sink that fails outright (disk full, permission denied) behaves as before: the failure is logged, the record reads as missing, and calls carry on. Not covered: the server's own log lines still go to stderr from the event loop, so a stderr pipe that stops draining blocks the server as it did before.
- **A write whose outcome is unknown is no longer reported as a failure.** A create, update or delete that timed out or lost its connection after the request was sent was reported as a plain "transport error" by the Network, Protect and Access clients (the Integration API already said the outcome was unknown). Every client now says the outcome is unknown and marks the error so the tools act on it. `create_iot_network`, `create_guest_network` and `provision_homelab_service` no longer roll back around such a step: rolling back could delete the network a WLAN that did land points at, or leave a port forward open while reporting a clean rollback. They stop, roll nothing back, and return `outcome_unknown` naming the step, with `partial` listing what exists. `restore_config` does the same, naming the action in `outcome_unknown`. `start_firmware_update` no longer stops with "the rest were not touched" while a device it may have started is flashing: it watches the device, which settles the outcome, and never sends the command twice. A write answered 502 or 504 by the UniFi OS proxy is treated the same way. A connect failure (refused, connect or pool timeout, a failed proxy tunnel) still means nothing was sent, and a query sent as a POST (system log, flows, sessions, speedtest history) that times out is a failed read.
- **Composite failures say whether rollback finished.** Failure envelopes from the three composites and `restore_config` carry `rollback_complete`, false when any rollback step left something on the controller.
- **A refusal sent with HTTP 200 is an error, not an empty answer.** A legacy Network response with `meta.rc: "error"` and an Access response whose `code` is not `SUCCESS` now raise. Before, the empty `data` beside them read as "no firewall rules", "0 expiring credentials", or a created record of `{}`.
- **List reads that answer something other than a list raise.** The v2 reads behind `list_firewall_policies`, `list_firewall_zones`, traffic rules and routes, content filters, AP groups and anomalies turned any non-list body into `[]`, so `audit_open_ports` could report a clean WAN off a failed read (the class of #112). A `{"data": [...]}` wrapper is now read; anything else raises.
- **Paged lists are read whole or not at all.** The Integration API list behind zone policies stopped at the first page when `totalCount` was missing (200 of 201 policies, and `restore_config` would then plan a duplicate create) and paged without limit against a console that ignored `offset`. It now reads until a short page, raises on a repeated page, and stops at 50 pages with an error. Access list reads followed no `pagination` at all; they now follow `page_num` and `page_size` up to `pagination.total` (or the event limit), and raise rather than return part of a list. A refusal echoing a submitted secret is described the way an HTTP error is, with the secret masked. The Access paging parameters are inferred from the response and not verified on a hub that pages.

### Dependencies

- Lockfile recompiles (#302, #305, #313, #318, #324), python-minor-patch group (#309, #315), opentelemetry (#310, #316), GitHub release action (#317), docs site (#308, #314, #319, and css-select 7 in #324).


## [0.35.0] - 2026-12-06

> **Update every access point and switch on one approval.** A new background job updates all adopted access points and switches that have firmware waiting, access points first, one at a time, after a single approval of the device list, and reports each device's final version. Camera firmware can now be read, but not started (no Protect API can start it).
>
> **Behaviour changes to check before upgrading:** none. Three tools are added; no existing tool changes.

### Added

- **Rolling firmware update on one approval.** `start_firmware_update` updates every adopted access point and switch that has firmware waiting, access points first, one at a time, after a single approval of the device list (one `confirm_destructive_action` in the default token mode, one prompt with `MCP_UNIFI_APPROVAL=elicit`, opt-in). Each device takes the firmware the controller offers on its turn; the job runs in the background on the server, waits for each device to come back online on a new version (20-minute deadline), stops at the first failure, and reports each device's final version, flagging any that differ from the version offered at approval. Gateways are listed, not updated. `get_firmware_update_status` reports progress and the summary. Risk `critical` (ADR 0012). (#296)
- **`list_camera_firmware`** (Protect): each camera's firmware, latest firmware, update waiting, updating now. Report only: no Protect API can start a camera update. Needs the protect module; firmware state needs `protect_api="internal"`. (#296)

## [0.34.0] - 2026-12-05

> **A person can approve the risky changes, when you turn it on.** Approval by MCP elicitation is new and opt-in: with `MCP_UNIFI_APPROVAL=elicit`, high and critical changes ask the person through their MCP client before they run. An operator can narrow each client with a policy file, approvals are recorded in the audit log, and two new tools read and change which mDNS services the gateway forwards between networks.
>
> **Behaviour changes to check before upgrading:** none for clients that worked on 0.33.0. `MCP_UNIFI_APPROVAL` defaults to `token`, the same preview and `confirm_destructive_action` handshake as before. One configuration case refuses startup: a policy file entry keyed by `client-N` for a bare token (the policy file itself is new and opt-in).

### Added

- **mDNS proxy tools.** `get_mdns_settings` (read-only, low) shows the gateway's mDNS reflector: `mode` (`auto`, `all` or `custom`), the predefined and custom service lists, and network coverage from all three places a controller keeps it (the Network 11 v2 `global/config/network` object, the setting's own mirror, and each LAN's `mdns_enabled` flag), with `sources_agree` (null when fewer than two sources report) because on Network 11.0.99 they disagree. `set_mdns_services` (high) adds or removes custom service types such as `_home-assistant._tcp`. It recomputes the list from a fresh read at apply time so every existing service is kept, refuses `all` and unknown modes, changes `auto` to `custom` only with `switch_to_custom=True` and only when the controller lists its predefined services (all of which are kept), refuses a confirm whose mode change differs from the preview, serializes confirmations per controller, defaults to a dry run showing the full before and after state, and reads the write back, erroring if the controller answered ok without storing it. It never changes which networks are covered. Setting shape probed read-only on a UCG-Fiber (Network 11.0.99). (#295, #299)
- **Approval by elicitation, opt-in (`MCP_UNIFI_APPROVAL=elicit`).** With it set, a `high` or `critical` tool runs only after an explicit yes from the person through the MCP client, on both protocol eras (pushed `elicitation/create` up to 2025-11-25; `InputRequiredResult` and retry on 2026-07-28) and both transports. Decline, cancel, no answer in 5 minutes, a malformed answer, a client without the elicitation capability, or an expired, replayed or mismatched approval refuse with `denied_by: "approval"`. Dry runs and low and medium tools are not asked about; read-only mode and client scoping refuse first. Headless clients answer cancel and are refused, so leave this off for clients that cannot show the question. In this mode deletes, `restore_config`, `set_guest_portal` and `set_mdns_services` ask the person with the resolved target in the prompt and run in the same call, and `confirm_destructive_action` is refused. ADR 0014 supersedes ADR 0004. (#284, #298)
- **The approval prompt is built to be read, not trusted.** Every value is shown whole and losslessly (invisible and control characters as escapes), secrets are masked leaf by leaf, and the prompt names the controller the call resolves to; a change too large to show (over 32 values per block or a prompt over 24,000 characters) is refused unasked. Schema-invalid and unknown-tool calls get their ordinary refusal and are never turned into a question, and an unanswered question is recorded once as `denied_by: "approval"` under the preview's `operation_id`. (#284)
- **Per-client policy file** (`MCP_UNIFI_POLICY_FILE`, opt-in). Per client id: `controllers` (allowlist, checked against the controller a call resolves to, including the default when `controller=` is omitted), `max_risk` (`low`, `medium`, `high`, `critical`), `allow` and `deny` tool lists. Every field only narrows; deny wins over allow; `allow` never lifts `max_risk`; a client with no entry gets the `default` entry, or is refused everything when there is none. Refused tools are hidden from `tools/list`, refused calls get the same message as a scope refusal and are audited with `denied_by: "policy"` and the entry and rule that fired. Runs after module scope and before read-only mode. A missing, malformed or inconsistent file (unknown tool, controller, tier, or with auth on, client id) refuses startup with a message that names the location, never a value. ADR 0015. (#283)
- **A person's approval is recorded in the audit log.** Under `MCP_UNIFI_APPROVAL=elicit`, the record of a high or critical change that ran after the person said yes carries `approved_by: "elicitation"`. It is `null` on everything nobody was asked about, and on every call in the default `token` mode. `jq 'select(.approved_by)' audit.jsonl` lists the approved changes. Records written before this field read as not approved. (#294)

### Changed

- **`MCP_UNIFI_APPROVAL` defaults to `token`**, so an upgrade from 0.33.0 keeps the preview and `confirm_destructive_action` handshake. A start in `token` mode, default or set explicitly, logs one INFO line saying the handshake is ceremony, not consent, and naming the `elicit` opt-in. (#284, #298)
- `MCP_UNIFI_APPROVAL` is configurable from `.env.example`, the Desktop bundle form (`manifest.json`), the Helm chart, `server.json` and `smithery.yaml`. (#284, #298)
- Server instructions say that with `MCP_UNIFI_APPROVAL=elicit` high and critical changes ask the person first, and not to retry a refusal unasked. (#284, #298)
- **A policy file entry keyed by `client-N` for a bare token refuses startup.** That id is the token's position in the list and moves when a token is added or reordered, which would move the entry to another client. Name the token (`name:token`, or `MCP_UNIFI_CLIENT_ID` for a token file) and key the entry by the name. (#294)

### Dependencies

- Lockfile recompiles (#282, #290, #291, #293), python-minor-patch group (#287), opentelemetry-exporter-otlp-proto-http (#289), python base image digest (#285), GitHub Actions minor and patch group (#288), docs site Starlight (#286).

## [0.33.0] - 2026-11-29

> **Cheaper to read, harder to steer.** Every tool now declares a risk tier,
> controller text is neutralised before an agent reads it, and responses are
> smaller: minified JSON, compact device and client lists by default, server
> instructions, titles, and schema enums and bounds.
>
> **Behaviour changes to check before upgrading:** `list_devices` and
> `list_clients` return compact records unless called with `compact=false`
> (and `list_clients` drops `_id` by default); responses are minified JSON;
> controller strings are cleaned and capped at 4,096 characters (not in
> `backup_config`); name lookups refuse two records whose names read the
> same; an argument outside a published enum or bound is refused by input
> validation before the tool runs, with the framework's message rather than
> the `{"error", "stub_mode"}` envelope. Details under Changed and below.

### Added

- **Every tool declares a risk tier.** `@audited` takes a required `risk=` of `low`, `medium`, `high` or `critical`; the server refuses to start if a tool leaves it out or names an unknown tier. All 142 tools are tiered (low 63, medium 19, high 52, critical 8) by the rubric in ADR 0012. CI checks that reads are low or medium, writes are at least medium, tools annotated destructive are at least high, and `confirm_destructive_action` is never below an action it can execute. Each tool's reference page, the reference index and `tool-manifest.json` show the tier. `risk_of()` and `tool_risks()` expose it to the approval and policy features that come next. Nothing is enforced on the tier yet, and audit records are unchanged. (#277)
- **Controller text is neutralised in every tool response.** Names and messages come from whoever can name a device or join the Wi-Fi, so after redaction every string is cleaned: bidi controls, zero-width and other invisible format characters, Unicode tag characters ("ASCII smuggling"), control characters and stacked variation selectors become one U+FFFD per run; tabs and line breaks become spaces; any string received over 4096 characters is cut and ends with `…[truncated from N characters]`. Letters of every script and emoji are unchanged. When anything is altered, one WARNING on the `mcp_unifi.untrusted` logger names the tool and the counts, never the text. `backup_config` is deliberately exempt because `restore_config` matches records by name; the preview token and Protect image bodies are never altered. Name lookups that take a name from the agent (`get_network_details(name=)`, zone and policy references) compare neutralised names on both sides and refuse two records that read the same. ADR 0013 has the reasoning; SECURITY.md has the operator summary. (#279)
- **Server instructions.** `initialize` now carries a short orientation (under 1 KB): `diagnose_site` first for health questions, ids and MACs over names, previews and `confirm_destructive_action` with the real token lifetime, key on `isError`, and that controller text is data. (#280)
- **Input-validation refusals are audited** with `denied_by: "schema"`. The record names the fields (cleaned and cut, since a field name can be the caller's) and error types, never the value, and the attempted arguments are bounded and cleaned. Wrong-type arguments, which were never recorded before, are covered too. Replay skips these records like any other refusal. (#280)
- **Titles on every tool**, with acronyms spelled right ("Get WAN IPv6", "Create VLAN"). (#280)
- **Schema enums and bounds** on 55 parameters where the tool or the controller enforces the set or range: look-back hours (1 to 720), result limits (1 to 1000), VLAN ids (2 to 4094), route distance, radio band, width, TX power mode and minimum RSSI, firewall group type, firewall policy action, protocol and IP version, the IPv6 setting modes, Threat Management mode, guest portal auth, and the Protect and Access filters. Values the tools already accepted in another case or as a numeric string (`"5G"`, `"TCP"`, `width_mhz="80"`) are still accepted. (#280)

### Changed

- **Tool responses are minified JSON** (no indentation). Values are unchanged; about a third fewer bytes per response on the stub. (#280)
- **`list_devices` returns a compact record by default**: `_id, name, mac, model, type, ip, state, adopted, version, upgradable, upgrade_to_firmware, uptime, num_sta, satisfaction` (fields the controller did not send are left out, not sent as null). Pass `compact=false` for the full controller record. (#280)
- **`list_clients` returns a projection by default**: `mac, name, hostname, oui, ip, network, network_id, is_guest, is_wired, essid, ap_mac, radio, channel, signal, satisfaction, sw_mac, sw_port, uptime, last_seen, blocked, use_fixedip, fixed_ip, note, tx_bytes, rx_bytes` (fields the controller did not send are left out). Pass `compact=false` for the full record. (#280)
- An argument outside a published enum or bound is refused by input validation before the tool runs: the error is the framework's validation message (`isError: true`), not the `{"error", "stub_mode"}` envelope. `set_threat_management(enabled=false)` with an unknown `mode`, `set_lan_ipv6` with `prefix_id` below -1, and `set_radio_min_rssi` with a positive `rssi_dbm` were ignored before and are now refused. (#280)

### Fixed

- An unknown `controller` no longer wraps its error message in an extra pair of quotes. (#280)

## [0.32.0] - 2026-11-29

> **Errors you can trust, and an audit log you can check.** Every failure and
> refusal now sets `isError: true`, and every audit record can be tied to the
> change it belongs to and checked for edits.
>
> **Behaviour changes to check before upgrading:** clients whose MCP library
> raises on `isError` (fastmcp's `Client.call_tool` does by default) will now
> see an exception where they used to get a result carrying the error
> envelope, and need `raise_on_error=False` to read it. The audit `schema`
> field moves from `"1"` to `"2"`; existing logs are never rewritten. Details
> under Changed.

### Added

- **Audit records can be followed and checked.** Every audit record now carries a unique `event_id` and an `operation_id`. A destructive preview and the `confirm_destructive_action` that executes it share one `operation_id`, so `jq 'select(.operation_id == "…")'` returns the whole change in order. Each record also carries `prev_hash` and `hash`, forming a SHA-256 chain, and the new `mcp-unifi-audit-verify` command checks it. Within one segment, an edited, removed, reordered or inserted record is detected, unless whoever changed the file also recomputed the hashes. Not detected: records removed from the end of a segment or the end of the file, a removed, duplicated or reordered whole segment or whole rotated file, a full rewrite. Exit codes: 0 verified, 1 break, 2 usage, 3 verified with warnings (needs a look; not a pass, not proof of tampering). ADR 0011 has the reasoning. (#272)

### Changed

- **Every tool failure and every refusal now sets `isError: true`.** Tool errors and read-only refusals used to return the `{"error": ..., "stub_mode": ...}` envelope with `isError: false`, so a client keying on `isError` read a failed call as a success. The response middleware now sets the flag for every envelope, for every client revision and response mode. Clients whose MCP library raises on `isError` (fastmcp's `Client.call_tool` does by default) will now see an exception where they used to get a result, and need `raise_on_error=False` to read the envelope. (#271)
- **A per-client scope denial is now the standard error envelope**, `{"error": "Tool '<name>' is not available to this client.", "stub_mode": ...}`, instead of a plain-text error. The message is unchanged and still names nothing, and `denied_by: "scope"` is still recorded in the audit log only. (#271)
- **Compact mode no longer summarises an error.** With `MCP_UNIFI_COMPACT_RESPONSES=true`, an error's text block is the full envelope. (#271)
- Audit `schema` is now `"2"` (about 280 bytes more per record). Existing logs are never rewritten: the first record after an upgrade starts a new chain segment marked `chain_start: "after_unchained"`, and older records verify as "unchained". Replay reads both. (#272)
- `mcp-unifi-replay --real` marks its records as replays before they are hashed, instead of rewriting `client_id` on the way to the sink. (#272)

## [0.31.0] - 2026-11-28

> **UniFi Network 11.** Network 11.0.97 moved every site to the Zone-Based
> Firewall, and record ids are now UUIDs with the old ObjectId kept as
> `legacy_id`. This release makes the server safe on that firmware: backups
> carry the firewall again, the legacy rule tools refuse instead of writing
> where nothing reads them, and network references accept either id.
>
> **Behaviour changes to check before upgrading:** the legacy
> `create_firewall_rule`, `update_firewall_rule` and `delete_firewall_rule`
> tools now refuse on Zone-Based Firewall sites, which is every site on
> Network 11 (use the `*_firewall_policy` tools); `restore_config` now
> defaults to `dry_run=True` (pass `dry_run=False` for the preview plus
> confirm token); the real `create_static_dhcp_lease` and
> `update_static_dhcp_lease` calls return a summary with new keys alongside
> the record's own fields; and those tools' dry runs, plus
> `provision_homelab_service`'s, now read the controller. Details under
> Changed and Fixed.

### Added

- `diagnose_site`: one read-only call that diagnoses a whole site. It reads
  devices, site health, clients, alarms and IPS detections, runs ten fixed
  rules with stable ids (`device.offline`, `device.not_connected`,
  `device.high_cpu`, `device.high_memory`, `device.upgradable`, `wan.down`,
  `health.subsystem_not_ok`, `wifi.weak_signal_clients`, `alarms.active`,
  `threats.detected`), and returns a verdict (`healthy`, `degraded`,
  `critical`, `unknown`), findings that keep observed controller values apart
  from the rule's conclusion, the rules it could not evaluate and why, and the
  next tool to call, addressed to the diagnosed controller. No model, no new
  endpoint, deterministic output. A failed read, a failed IPS route or a
  malformed row never reads as healthy. See ADR 0010.

### Changed

- `restore_config` now defaults to `dry_run=True`: a call with defaults
  returns the plan, writes nothing and mints no token. Pass `dry_run=False`
  for the preview plus confirm token, then `confirm_destructive_action` to
  apply.
- `create_static_dhcp_lease`, `update_static_dhcp_lease` and
  `provision_homelab_service` accept a network's `_id` or `legacy_id`, refuse
  an unknown or ambiguous reference before writing (dry run included), and
  send the network's `_id`. An existing binding to the same network is left
  untouched.
- `update_static_dhcp_lease` and `create_static_dhcp_lease` real calls now
  return the dry run's summary shape plus what was applied, instead of only
  the controller's write response (which can be `{}`). New keys: `dry_run`
  (`false`), `controller`, `updated` (`{mac, user_id, patch}`) or `created`
  (`{dhcp_lease: payload}`), `sent_fields`, `record` (the user record re-read
  after the write, `null` if it could not be read), `summary`,
  `read_back_error` (only when the read-back failed; the write is not
  reported as failed), and on update with a `network_id`, `network_binding`
  (`{requested, _id, name, network_id_sent, reason}`, also in the dry run).
  Additive: the record's own fields stay at the top level. Reported by
  MarkusNiGit in #219.
- The `create_static_dhcp_lease`, `update_static_dhcp_lease` and
  `provision_homelab_service` dry runs now read the controller: the network
  list (to resolve `network_id`), and for update and provision a MAC lookup.
  A dry run fails if the controller is unreachable.
- `restore_config` writes a lease's `network_id` as the target network's UUID
  `_id`, including a lease the backup holds by `legacy_id` restored onto the
  same controller. What a Network 11 controller stores for that write is not
  verified live.
- Stub mode returns Network 11 record shapes: UUID `_id`s, `legacy_id` on
  networks and WLANs, a static lease's `network_id` as the network's
  `legacy_id`.
- Tool descriptions and docs state that Network 11.0.97 and later run the
  Zone-Based Firewall on every site and that the legacy firewall rule tools
  apply only to older consoles. The `list_events` and `list_alarms`
  descriptions no longer say the log fails on Network 10.5 and 10.6. New
  "UniFi Network 11" section in the README and on the docs site.

### Fixed

- `backup_config` carries Zone-Based Firewall policies again (operator-created
  only) and the zones they use, with zones, networks and firewall groups stored
  by name. Since Network 11 every site is zone-based, so backups previously held
  no firewall at all. `restore_config` recreates or updates those policies
  through the Integration API, matching on name plus source and destination
  zone and mapping ids by name on the target. An update puts every field back
  to the backup's value, and a policy edited after the preview is refused at
  confirm (counted and named). Zone-wide policies are backed up but not
  restored, because restore cannot prove a zone holds the same networks on the
  target. A policy naming a network that is not in its zone on the target is
  held back. Restore warns where evaluation order may differ and never
  reorders. It never writes a controller-managed policy or a zone, never
  deletes a policy, and blocks with a reason any policy that references
  something the site lacks or that cannot be written exactly, whose copy on the
  site runs on a schedule, whose network, zone or group name is shared on the
  backed-up site, and any name plus zone pair the backup holds twice. Backups
  without the new sections restore as before.
- `create_firewall_rule`, `update_firewall_rule` and `delete_firewall_rule`
  refuse on Zone-Based Firewall sites (every site on UniFi Network 11) with an
  error pointing at `create_firewall_policy` / `update_firewall_policy` /
  `delete_firewall_policy`, instead of writing into the legacy rule store. The
  delete refuses again at confirm time if the site migrated after the preview,
  and `restore_config` re-checks at confirm before applying legacy firewall
  rule changes. Legacy, unsupported and `UNIFI_WRITE_API=private` sites are
  unchanged.
- Integration API (v1) writes wait 60 s instead of 15 s, outlasting the
  up-to-40 s request stall fixed in UniFi Network 11.1.58. A v1 write that
  still times out reports that its outcome is unknown and to check with the
  matching list or get tool before retrying; it is never replayed on the
  private API.
- Static leases that store their network by `legacy_id` (UniFi Network 11)
  resolve to their network everywhere: `restore_config` restores them instead
  of blocking them and remaps them to the target network's `_id`;
  `provision_homelab_service` rollback no longer treats the legacy and UUID
  forms of the same network as a change; honeypot lookups find the network in
  either form. Reported by MarkusNiGit in #219.
- `restore_config` no longer sends a backed-up record's `legacy_id` or
  `external_id` when it creates a network or WLAN; both are
  controller-assigned.

## [0.30.0] - 2026-11-24

> **Breaking: `list_events` and `list_alarms` return an object, not a bare
> list.** Both tools now answer with an envelope (`source`, `window`,
> `window_fully_read`, `total`, `returned`, `more_available`, and `events` or
> `alarms`). A caller that indexed the result as a list must read the
> `events` or `alarms` key instead. Both now read the v2 system log, take an
> `hours` look-back, and report any upstream failure as an error naming the
> path and HTTP status, never as an empty list. Details under Changed.

### Added

- **`list_threat_detections`: what Threat Management (IDS/IPS) detected or
  blocked.** Read-only. Takes `hours` (default 24, max 720), an optional
  `client` IP or MAC that keeps only detections with that address at either
  end, and `limit`. It reads two v2 routes and merges them:
  `POST .../traffic-flows` filtered to `INTRUSION_PREVENTION` (ports,
  protocol, signature, `blocked` / `allowed`) and
  `POST .../system-log/threat-alert` (the console's alerts and honeypot hits,
  no ports). A flow and an alert for the same detection are reported once.
  Each detection carries `time`, `action`, `src_ip`, `src_port`, `dst_ip`,
  `dst_port`, `protocol`, `signature`, `category`, `severity`,
  `client_name` and which route it came from. Both routes failing is an
  error naming each path and HTTP status; one failing, or one cut at the
  2000-row scan cap, returns what was read under a leading `warning` and
  `complete: false`, and the warning says when a `client` filter ran over
  that partial set. A honeypot hit takes the touching device (`CLIENT`) as
  its source, so a client-IP filter finds it only when `CLIENT` carries an
  IP; when it names the device by MAC alone, filter on the MAC. A honeypot
  flow and its alert are listed once, labelled `honeypot`. Following kcorr's
  rule, a honeypot alert is treated as a duplicate of any honeypot flow from
  the same source (IP or MAC) within 120 s without comparing the decoy, so an
  alert-only hit on a second decoy in that window can be folded into the
  first. The legacy
  `/stat/ips/event` route answered 404 on the maintainer's console and is
  not tried.

### Changed

- **BREAKING (`list_events` and `list_alarms` result shape).** Both tools
  now return an object instead of a bare list; callers that indexed the list
  must read `events` or `alarms` from it. Details in the next entry.
- **`list_events` and `list_alarms` read the v2 system log, and answer in an
  envelope.** On the UCG-Fiber this server is tested against (Network
  10.5.67), `/stat/event` answers 404 and `/list/alarm` answers 400, so both
  tools had nothing to read. Art-of-WiFi dates the same removals to Network
  11.x, unpoller to 10.x. `list_events` now reads
  `POST .../v2/api/site/<site>/system-log/all` and `list_alarms` reads
  `.../system-log/critical`, the replacements the Art-of-WiFi client
  documents. Both take a new `hours` look-back (default 24). The legacy route is tried only when the v2 route answers 404 or 405, so a 401
  or 500 on the v2 route is reported as itself rather than hidden behind an
  older 404. The result is now an object, not a bare list: `source` (the
  route that answered), `window`, `window_fully_read`, `total`, `returned`,
  `more_available`, and `events` or `alarms`. No source states the order the
  controller returns rows in, so the tools read the whole window (up to 2000
  rows), sort newest first, and only then apply `limit`. A window not read to
  the end (the cap, a `total_element_count` above the rows read, a full page
  with no paging metadata, or an empty page that still claims more) says so
  with `window_fully_read: false` and a `note`. The legacy fallback sorts
  too; its envelope says `more_available: true` when rows were dropped and
  notes that the controller applied its own `_limit` / `_sort`.
  `list_alarms(archived=True)` still reads only the legacy route, because the
  v2 log has no archived state, and on 10.5.67 that is an error that says so.
  Stub mode answers in the same shape.

### Fixed

- **A log route that fails is an error naming the path and status, never an
  empty list.** Every failure of the three log tools (HTTP error, transport
  error, or a 200 whose body is not a system-log page) is returned as
  `{"error": ...}` with the full `/proxy/network/...` path, the HTTP status
  and the controller's error code, so one call says which route is wrong.
  An empty list now only ever means the controller answered and had nothing
  in the window. `UniFiError` carries the HTTP `status` and error `detail`
  so the fallback decision reads the status instead of parsing the message.
  A 200 whose body is not JSON is reported as an HTTP 200 answer, not as a
  transport failure. `tests/network/test_system_log.py` pins this with 404,
  400, 401, 403, 500, 503, transport, non-JSON and bad-body cases.
- **`pyproject.toml` asks for the PyYAML the image actually ships.** The
  package pinned `pyyaml==6.0.3`, but PyYAML was never listed in
  `requirements.in`, so the lock carried it only as a transitive dependency
  and the #255 recompile moved it to 6.0.4. The image installs from
  `requirements.lock` and shipped 6.0.4 while the package metadata asked for
  6.0.3, and `pip` reported the conflict on every install from the lock. Both
  now say 6.0.4, and `requirements.in` pins PyYAML like every other direct
  dependency. `tests/test_dependency_pins.py` fails when any exact pin in
  `pyproject.toml` is missing from, or differs from, `requirements.in` /
  `requirements-dev.in` or its lock.

## [0.29.0] - 2026-11-13

### Added

- **A configured gateway that stub mode is ignoring is now announced, at
  startup and in every answer.** `STUB_MODE` defaults to true, and the
  controller config is built from `UNIFI_HOST` plus a key (or
  `MCP_UNIFI_CONTROLLERS_FILE`) in either mode. So someone who configured
  their gateway and never set `STUB_MODE=false` got the simulator's made-up
  devices, which look real, with nothing saying so. In that state the server
  now logs one `SIMULATED DATA` warning at boot naming the setting that
  supplied the gateway (never a value) and whether `STUB_MODE` was unset or
  set to true, and appends one plain-text line to every tool result:
  "NOTE: this answer is simulated sample data, not your network...". The line
  is a separate text block after the tool's own JSON, so `content[0]` and
  `structuredContent` are byte for byte what they were, and a bare-list
  result keeps its shape. Plain stub mode with no gateway configured, and
  real mode, are unchanged. The `STUB_MODE` default itself is unchanged:
  flipping it is a breaking change left to a later decision.
  `tests/test_stub_mode_notice.py` covers the env and controllers-file
  routes, the Desktop form's explicit `STUB_MODE=true`, error results, and
  the three states that must stay silent.
- **The Claude Desktop bundle's form has a Read-only setting, on by
  default.** It maps to `MCP_UNIFI_READONLY`. The Stub Mode field is now
  titled "Stub Mode (sample data)" and says plainly that every answer is
  made-up while it is on, and to turn it off to see your own network. The
  form's default for Stub Mode is unchanged.
- **The README opens with "Install in Claude"**: a copy-paste
  `claude_desktop_config.json` that runs this release through `uvx` with
  `STUB_MODE=false` and `MCP_UNIFI_READONLY=true`, the config file location
  on macOS and Windows, where the API key comes from, the matching
  `claude mcp add`, and what has been tested where. The Claude Desktop,
  Claude Code and uvx docs pages lead with the same read-only form. A docs
  test pins the section's shape, and another fails any pinned
  `mcp-unifi@vX.Y.Z` install URL that does not match `pyproject.toml`, so the
  release PR bumps it with the other version surfaces.

### Changed

- **Desktop bundle users who make changes through Claude must untick
  Read-only after upgrading.** The new Read-only field defaults to on, so a
  bundle install that wrote to the network before this release becomes
  read-only on upgrade: mutating tools are hidden and refused until the
  field is unticked in Settings → Extensions.
- **The `.dxt` bundle's manifest requires Python 3.13 exactly**
  (`>=3.13,<3.14`, was `>=3.13,<4.0`). Its compiled packages are built for
  CPython 3.13 and do not load on 3.14. A packaging test ties the range to
  the Python `release.yml` builds the bundle with.
- **The `.dxt` bundle's manifest declares Linux as its only platform.** The
  release workflow builds the bundle on Linux x86_64 with
  `pip install --target`, so the compiled packages inside it are Linux
  builds. Started on macOS (Apple silicon, Python 3.13), the 0.28.0 bundle
  fails at its first import (`ImportError: cannot import name 'ArgsKwargs'
  from 'pydantic_core._pydantic_core'`); Windows needs Windows builds of the
  same packages. The manifest named darwin and win32 regardless. The README
  and the `.dxt` docs page now say the bundle is built for Linux x86_64 only
  and point macOS and Windows users at the `uvx` config. A packaging test
  fails if `compatibility.platforms` names a platform `release.yml` does not
  build the bundle on. Claude Desktop for Linux is a beta (Ubuntu and
  Debian, x86_64 and arm64); the bundle has x86_64 builds only and has not
  been tried there. Follow-ups: one bundle per platform, and the manifest
  launching `python`, a command the macOS test machine did not have at all
  (only `python3`).
- The docs said stub mode returns two devices. It returns three.

### Fixed

- **The release version check no longer fails on a long changelog section.**
  `scripts/check_version_surfaces.sh` tested the section with
  `printf "$notes" | grep -q` under `pipefail`. `grep -q` exits at the first
  match; with a long section `printf` was still writing, took a broken pipe,
  and the check reported "no non-empty section" on a correct tree. It stopped
  the first 0.28.0 tag run (a re-run of the same commit passed, since it is a
  race). The test is now a single `awk` call with no pipe.
  `tests/test_version_surfaces.py` is the script's first test: it covers the
  long section, a missing, empty or whitespace-only section, a disagreeing
  surface, and the default version.

## [0.28.0] - 2026-11-11

### Added

- **Every environment variable the server reads is on the configuration page,
  and a test keeps it that way.** `UNIFI_OS_USERNAME`, `UNIFI_OS_PASSWORD`,
  `MCP_UNIFI_OTEL_ENABLED` and `MCP_UNIFI_OTEL_SERVICE_NAME` were missing from
  `reference/configuration.md`, and `.env.example` lacked the audit variables,
  `MCP_UNIFI_MODULES_ENABLED`, `MCP_UNIFI_CONTROLLERS_FILE`,
  `MCP_UNIFI_DEFAULT_CONTROLLER`, `UNIFI_PROTECT_API`, `UNIFI_WRITE_API`,
  `UNIFI_ACCESS_API_KEY_FILE` and `UNIFI_OS_PASSWORD_FILE`. All are listed now.
  The docs also say what was never written down: `MCP_UNIFI_MODULES_ENABLED`,
  the `MCP_UNIFI_AUDIT_*` variables and `MCP_UNIFI_OTEL_*` are read from the
  process environment only, so putting them in a `.env` file does nothing.
  `UNIFI_ACCESS_USERNAME` and `UNIFI_ACCESS_PASSWORD`, which the Access setup
  guide named, are read by nothing and are no longer mentioned as settings.
- **`update_clients` sets or clears the display name and note of one or
  more clients, and touches nothing else (#219).** Takes 1 to 100
  `{mac, name, note}` items. A field left out, or sent as `null`, is kept;
  an empty string clears it. `null` deliberately does not clear: clients
  that fill in every optional property send `"note": null` on a plain
  rename, and that must never wipe a note nobody mentioned. Each client
  whose values differ gets one partial `PUT /rest/user/{_id}` carrying only
  the changed fields, plus the controller's `noted` flag when it has to flip
  (it is true exactly when the record has a name or a note, which is what a
  UI rename was observed to do on Network 11.0.99). No `use_fixedip`,
  `fixed_ip` or `network_id` is ever sent, so a rename cannot create a
  reservation. The user records are read once for the whole batch. The same
  MAC twice is refused before anything is written, a malformed MAC, a
  control character, an unknown key or an item that sets nothing is refused
  by the schema, and one client failing does not stop the rest: every MAC
  gets its own `status` (`updated`, `unchanged`, `not_found`, `failed`).
  When nothing was updated and nothing already matched, the response is an
  error envelope that still carries the per-MAC results. `dry_run=True`
  returns the `{old, new}` value of each field per client, with `noted`
  marked as dependent, and flags MACs the controller has no record of. The
  call writes one audit event that records the items as applied and
  replays; one event per changed client is a follow-up. Not live-verified:
  that the controller merges a body carrying only `name`, `note` and
  `noted`, and that an empty string clears through this endpoint.

### Changed

- **Tool results carry the full data in the text block again.** Since 0.19.0 a
  client that negotiated MCP `2025-06-18` or later got a one-line summary as
  the text block and the data only in `structuredContent`. A host is free to
  show the model only the text block, and Claude Desktop does, so there every
  read tool answered "returned 10 record(s). Full result is in
  structuredContent." and the model had nothing to work with. The negotiated
  revision says what the client library can parse, not what the host passes
  on, so the server cannot detect this. The default is now the shape the MCP
  specification asks for: the full JSON as text, plus the same payload parsed
  as `structuredContent`. Thanks to @Caleb79 for the report (#226).

  The summary form is still available as `MCP_UNIFI_COMPACT_RESPONSES=true`,
  for a host known to feed `structuredContent` to the model. **If you relied
  on the smaller text block, set it when you upgrade**; otherwise responses
  cost more tokens than they did on 0.27.0. Helm: `compactResponses: true`.
- **The full-text escape hatch has a documented name.**
  `FORCE_FULL_TEXT_RESPONSES` was the only way out of the behaviour above and
  appeared in no `.env.example`, README or reference page, with no
  `MCP_UNIFI_` prefix. It is now `MCP_UNIFI_FORCE_FULL_TEXT_RESPONSES`; the old
  name keeps working. Both response settings are in the configuration
  reference and in the startup log line.
- **The Protect and Access stubs behave more like a console.** They validate
  every id with `path_segment` as the real clients do, answer an unknown
  camera, event or id with "not found" instead of success (`get_snapshot`,
  `get_event_thumbnail` and `list_recordings` used to return data for any
  id), return copies rather than live records so a caller cannot edit stub
  state through a result, and honour `fail_next` on every method. The Network
  stub honours `fail_next` on its mutating methods, and the zone policy stub
  no longer gives a new policy the `index` of one still present after an
  earlier policy was deleted. Test-only; no change against a real console.
- **The audit log now reaches the container log in both shipped deployments. Operators will notice: audit lines now appear in `docker compose logs` and `kubectl logs`.** Both `docker-compose.yml` and the Helm chart run a read-only root filesystem with only `/tmp` writable, while the server's default audit sink is a file at `./audit.jsonl` under `/app`. Every write failed, the sink swallows failures by design, and an installed container recorded nothing. Both compose files now set `MCP_UNIFI_AUDIT_SINK=stdout`, and the chart has `audit.sink` (default `stdout`) and `audit.path` (used only with `sink: file`). An existing `.env` or `extraEnv` that sets the sink itself still wins in compose. Docs no longer say `/tmp` holds the audit log. A deployment that wants a file keeps it by setting the sink to `file` and mounting a writable volume.
- **The chart's default memory limit is 256Mi, up from 128Mi. Operators will notice this on upgrade.** The server measures about 89 MiB at idle with every module loaded and no traffic, which left the old limit almost no headroom for real requests. The request is unchanged at 64Mi, so scheduling is unchanged; only the ceiling moves. Set `resources.limits.memory` to go back.
- **Changing the chart-managed Secret now restarts the pod.** The Deployment had no checksum annotation, so `helm upgrade` with a new `unifi.apiKey` or `auth.tokens` updated the Secret and left the running pod on the old values. The pod now carries `checksum/secret` whenever the chart renders its own Secret. A Secret you supply with `existingSecret` is still not tracked. The default `podAnnotations` (a `prometheus.io/scrape: "false"` pair that pointed at a `/metrics` endpoint the server does not have) is now empty.
- **`unifi.verifySSL` is unset by default instead of `false`.** The chart always sent `UNIFI_VERIFY_SSL=false`, which the server reads as an explicit choice, so a pinned certificate (`UNIFI_PINNED_CERT`) or a file-backed key (`UNIFI_API_KEY_FILE`) set through the new `extraEnv` failed startup or lost its verify-by-default. An existing install with an inline key behaves exactly as before, because the server's own default for that shape is also `false`. A values file that sets `verifySSL` explicitly renders the same as before.
- **`update_static_dhcp_lease` no longer requires `network_id` (#219).** It
  is sent only when given; left out, the record keeps the network it already
  has, which is how the long-standing Art-of-WiFi client's
  `edit_client_fixedip` treats it. The parameter keeps its position, so
  existing callers are unaffected. The tool still always reserves an IP; its
  description now points at `update_clients` for a rename with no
  reservation. Not live-verified with `network_id` omitted.

### Fixed

- **A network or WLAN create accepted by the Integration API is never
  replayed on the private API.** When the v1 POST answered 2xx but the body
  carried no `id`, `IntegrationWrites.create_network` and `create_wlan` fell
  through to the private-API create, so one tool call made two objects: a
  VLAN or SSID the console now holds twice, with only the private copy known
  to the composite's rollback. The fallback is for a 4xx, where the console
  changed nothing. A 2xx with no id now raises instead, the same way
  `create_firewall_policy` already did, and the three share one check.
- **`provision_camera` changes only the settings you pass.** Its defaults
  (`recording_mode="motion"`, `sensitivity=50`, `retention_days=7`,
  `privacy_enabled=False`) were applied on every call, so
  `provision_camera(camera_id=..., sensitivity=60)` also reset a camera's
  recording mode to motion, its retention to 7 days and released an engaged
  privacy mask. All four parameters now default to "leave alone", and only the
  steps for the settings passed are sent. **Behaviour change:** a call with no
  setting at all is now an error ("needs at least one of ..."), where before it
  silently applied the four defaults. `dry_run=True` now reads the camera and
  returns a `changes` list with the `before` and `after` value of each setting
  it would change, instead of only the requested patch.
- **`provision_camera` treats a step that returns no camera record as a failed
  step.** `update_camera` returns `None` when the camera was not found or the
  controller replied with an empty body, and the composite recorded that as
  success and, worse, skipped that step when rolling back. Now a `None` stops
  the run, the steps that applied (and the unconfirmed one, which may have
  applied) are restored, and the error names the step in a new `failed_step`
  key. A restore that gets no record back is reported as
  `restore_unconfirmed` rather than `restored`. Not live-verified: if a real
  Protect console answers a successful PATCH with an empty body, this makes
  the composite fail on it.
- **`list_motion_events` and `list_smart_detections` filter before they limit.**
  The controller applied `limit` first, and the camera and detection-type
  filters ran afterwards in this server, so asking for 10 vehicle detections
  or 20 motion events from one camera returned nothing whenever newer events
  from other cameras or types filled the first page. A camera or type filter
  now asks the controller for the widest page (1000), filters, sorts newest
  first here, and only then applies `limit`.
- **`summarize_access_activity` counts agree and say when they are capped.**
  `denied` was computed as `total - granted`, so any event whose `result` was
  neither value counted as denied in the headline while the per-door and
  per-user counts did not. `denied` now counts `result == "denied"`, and a new
  `other` count holds the rest, so `granted + denied + other == total`. The
  500-event cap used to truncate silently: the result now carries
  `truncated` (and a `note`) when the window held more, and the cap keeps the
  newest 500 whichever order the controller returned them in.
- **`audit_expiring_credentials` no longer skips credentials it cannot place.**
  A credential whose `expires_at` was already in the past, or was a float, a
  string or epoch seconds, was dropped without a word, which reads as "not
  expiring". The result now has `already_expired` (with `days_since_expiry`),
  `unparseable_expiry` (id, type, label, user and the raw value) and
  `no_expiry_count` beside the existing `credentials` list. Floats in
  milliseconds are accepted. A number below 100000000000 (before 1973 as
  milliseconds, so seconds or a 0 placeholder) is reported as unparseable
  rather than as expired in 1970.
- **`get_snapshot` and `get_event_thumbnail` check what they are about to
  return.** The body went straight into base64 with no size limit and no check
  that it was an image, so a login page or JSON error body came back as a
  "jpeg" and a very large image went into the model's context whole. A body
  over 4 MiB, or one that does not start with the JPEG signature, is now an
  error. **Behaviour change** for a camera whose snapshot is over 4 MiB.
- **`limit` and `hours_back` are bounded on the Protect and Access tools.**
  A negative `limit` sliced the list from the end (`limit=-1` dropped the
  newest event), `0` returned nothing, and `hours_back` accepted any value.
  Both now follow the Network tools: `limit` must be 1 to 1000 and
  `hours_back` 1 to 720, otherwise an error. **Behaviour change:**
  `hours_back=0` is now an error instead of an empty window.
- **A controller answer that is not JSON is now a normal tool error.** A 2xx response whose body was an HTML login page, a proxy's own page or a truncated reply escaped all five clients (Network legacy and v2, Integration, Protect, Access) as a raw `JSONDecodeError`, which no tool handler catches. It now raises `UniFiError` naming the call, the status, the content type and the size, for example `UniFi GET /api/s/default/stat/sitedpi returned 200 with a body that is not JSON (text/html, 312 bytes)`. None of the body is copied into the message, because a login page or proxy error can echo request headers.
- **Access list tools no longer report "none" on a hub that wraps its answers.** `AccessClient` read an enveloped `{"code": "SUCCESS", "data": [...]}` body as an empty list, so `list_doors`, `list_credentials`, `list_visitors` and the rest returned nothing. Enveloped lists and records are now unwrapped; bare bodies behave as before, and a record that has its own `data` field is left alone. The Access base path and auth scheme are unchanged and still not verified against a real hub.
- **`list_top_talkers` returns clients on a real console.** It read `/stat/sitedpi`, a site-wide per-application report with no client in it, which this project's own live probe (UCG-Fiber, Network 10.4.57) found empty, so the tool answered `[]` on real hardware while the stub returned a tidy ranked list. It now ranks the connected-client list (`/stat/sta`, the source of `list_clients`) by bytes sent plus received, reading the `wired-*` counters for wired clients, and returns `mac`, `hostname`, `ip`, `tx_bytes`, `rx_bytes` and `total_bytes` from the real client and the stub alike. **Behaviour change:** the numbers are bytes since each client connected, not a daily or monthly total, and a client that has left is not listed. The fields come from the recorded probe; the ranking itself is not live-verified.
- **`get_speedtest_results` orders and limits in our code.** The real client returned the controller's rows as they arrived. Both the real client and the stub now sort newest first and apply `limit`. The stub's `trigger_speedtest` now returns only `{"started": true}`, like the real acknowledgement, and the measurement is read with `get_speedtest_results`.
- **`get_console_health` no longer calls a failed probe an outage.** When the Network status endpoint reported no readiness fields and the confirming live API call timed out or got a 401, 403, 404 or 429, the tool reported `network_app_down`. It now reports `unknown` as inconclusive, with the probe's error in `summary`. A confirming probe that answered 5xx, and a status envelope that declares the app down itself, still report down.
- **The console tools resolve the `default` controller alias.** `get_console_health`, `get_console_info` and `get_console_firmware` matched the controller name literally, so a deployment whose only controller is named something other than `default` failed these tools while every other tool worked. They now resolve the name the way the rest of the server does.
- **`list_events` and `list_alarms` say plainly that they do not work on Network 10.5 and 10.6.** The descriptions now lead with that, tell the model not to read the error as "no events" or "no alarms", and note that stub mode returns sample data either way. The unsupported-route error is now one sentence.
- **The Helm chart can configure everything its comments and docs said it could.** `values.yaml` and the install page promised multi-controller setups through "volume hooks" in `templates/` that did not exist: the Deployment had a fixed environment list and one volume, so no controllers file could be mounted, Access could not be configured, and none of `UNIFI_PROTECT_API`, `UNIFI_WRITE_API`, the `*_FILE` secret variables, `UNIFI_PINNED_CERT` or `LOG_*` could be set. The chart now has `extraEnv`, `extraEnvFrom`, `extraVolumes` and `extraVolumeMounts` (all empty by default, rendered only when set), and the install page shows a worked multi-controller example and an Access example that use them. The install page also no longer says an unconfigured chart falls back to stub mode: the chart sets `STUB_MODE=false`, the server refuses to start in real mode without controller config, and `unifi.stubMode=true` is how to ask for mock data.
- **Changing `service.port` no longer crash-loops the pod.** The probes were hardcoded to port 3714 while the container port and `MCP_PORT` followed `service.port`. They now target the named container port.
- **`existingSecret` no longer demands `UNIFI_API_KEY` when the key cannot be used.** With `existingSecret` set the chart required that key even in stub mode, or when `unifi.host` is empty and a controllers file carries the keys, so the pod stayed in `CreateContainerConfigError`. The reference is now optional in those two cases and still required for a real single-controller install.
- **The `networkPolicy` values say what an empty policy does.** `networkPolicy.enabled=true` with empty rule lists renders deny-all ingress and egress, including DNS, so the pod can neither be reached nor resolve the gateway. `values.yaml` and the install page now say so and carry an example that allows the ingress controller in and DNS plus the gateway out. The template is unchanged.
- **The MCP Registry entry describes an image that starts.** `server.json` said `STUB_MODE` defaults to true "so the image is functional out of the box", but the image serves streamable HTTP and exits at startup with "HTTP transport requires MCP_UNIFI_AUTH_TOKENS" unless a token is set, and the entry declared no auth variable. It now declares `MCP_UNIFI_AUTH_TOKENS` as a required secret, corrects the sentence, and adds `MCP_UNIFI_READONLY`, `UNIFI_API_KEY_FILE` and `UNIFI_PINNED_CERT`. The entry uses only fields it already used.
- **The default compose file stays parseable when you follow its certificate-pinning hint.** The hint was a commented second `environment:` key beside the real one, so uncommenting it as instructed made the file fail to parse. The hint is now a commented entry inside the existing block. The docs also say what actually works: `docker-compose.yml` already pulls the published image (the install page told readers to change `build: .` to an image line that already existed), `docker compose up --build` needs `-f docker-compose.example.yml` because only that file has a `build:` key, and `cp .env.example .env` comes first because `env_file: .env` is mandatory.
- **The Smithery stdio command keeps stdin open.** `smithery.yaml` ran `docker run --rm ... -e MCP_TRANSPORT=stdio` without `-i`, so the container's stdin was closed and a stdio server exited at once. The command now passes `-i`, and the module description no longer says "read-only in v0.10". Not verified against Smithery.
- **`mcp-unifi-replay` runs in a plain shell, inside a scoped deployment, and
  keeps rehearsals out of the audit log.** It built its server from the live
  environment, which had three effects. With no auth variables set it died
  with a raw `ValueError` traceback, because the default HTTP transport
  refuses to build without a token. With scoped tokens configured, every
  replayed call was refused, because an in-process call carries no identity
  for the scope check. And every replayed call, stub or real, was written to
  the environment's real audit sink, where a stub rehearsal looked exactly
  like a real event. Replay now builds an in-process server that needs no
  token and applies no client scoping, while still honouring
  `MCP_UNIFI_READONLY`. **A stub replay writes nothing to the configured audit
  sink.** A real replay (`--real` with `--i-mean-it`) is a real mutation and
  is audited in the configured sink with `client_id` set to
  `mcp-unifi-replay`; it refuses to run when the log being replayed is the
  file that sink appends to. A missing controller configuration in real mode
  is reported as a configuration error instead of a traceback. The CLI's
  flags are unchanged.
- **A mistyped audit sink fails at startup instead of on every call.** The
  sink was built on the first tool call, so `MCP_UNIFI_AUDIT_SINK=files`
  booted, reported healthy, and then failed every call. It now stops the
  server at startup with the same message. **The stdout sink with
  `MCP_TRANSPORT=stdio` also refuses to start**, since it would write audit
  lines into the JSON-RPC stream.
- **An audit log that cannot be written is reported, not silent.** A file
  sink whose path cannot be written (the default `./audit.jsonl` on a
  read-only root filesystem, which is what the shipped compose file and Helm
  chart use) dropped every record while every tool call succeeded. Startup
  now probes the path and logs one ERROR naming it and the fix
  (`MCP_UNIFI_AUDIT_SINK=stdout`, or a writable `MCP_UNIFI_AUDIT_PATH`), and
  `/health` carries `"audit": {"sink": "file", "writable": false}`. The server
  still starts and `/health` still answers 200, so deployments that boot today
  keep booting. **If you run the shipped compose file or chart unchanged, you
  will see this error until you pick a sink.**
- **Undocumented bare setting names now warn at startup.** `READONLY`,
  `DEFAULT_CONTROLLER`, `CONTROLLERS_FILE`, `AUTH_TOKENS`, `AUTH_TOKEN_FILE`,
  `CLIENT_ID`, `AUTH_REQUIRED` and `COMPACT_RESPONSES` were read as the
  matching `MCP_UNIFI_` settings, because environment matching is
  case-insensitive, though no document names them. A stray `CLIENT_ID` from
  unrelated tooling could abort boot, and a stray `AUTH_REQUIRED=false` turned
  authentication off. They are still read in this release, so nothing that
  works stops working, but each one supplied only by its bare name (in the
  environment or `.env`) now logs a warning naming the `MCP_UNIFI_` variable
  to use, without its value. **The bare names will stop being read in a later
  release.** `FORCE_FULL_TEXT_RESPONSES` is documented and gets no warning.
- **The missing-token startup error tells a local user about stdio.** A
  `uvx` or `pipx` install started without `MCP_TRANSPORT` lands on the HTTP
  transport and stops with "HTTP transport requires MCP_UNIFI_AUTH_TOKENS".
  The message now adds that a local stdio client (uvx, pipx, Claude Desktop)
  needs `MCP_TRANSPORT=stdio` and no token. The default transport is
  unchanged.
- **`mcp-unifi-pin-cert` says when it trusted a certificate on first use.**
  Its docstring said the operator could compare the fingerprint before the
  file was written, but without `--expect-fingerprint` it wrote immediately.
  It still does (the documented usage is unchanged), and now prints a warning
  on stderr saying the certificate was trusted on first use and how to check
  it; `--help` says to pass `--expect-fingerprint` to check before writing.
- **A traced call names the controller it actually used.** A tool that
  resolves its controller late (`confirm_destructive_action`) recorded the
  right one in the audit log while its span kept the one from the arguments.
  The span now carries the same controller as the audit record.
- **Confirming a honeypot delete removes only that honeypot.** `delete_honeypot`
  built the new `honeypot` list when the preview was made, and the confirm
  step wrote that snapshot back. A honeypot created while the token was
  outstanding was deleted with it, and if the snapshot was empty the feature
  was switched off. The confirm step now re-reads the `ips` setting and
  removes only the previewed entry; if that entry is already gone it reports
  "not found" and writes nothing.
- **Device and client tools find a MAC in any case or separator.** Only the
  stats tools lower-cased the MAC, and none handled separators, so
  `F4:E2:C6:00:00:02`, `f4-e2-c6-00-00-02` or `f4e2.c600.0002` came back
  "device not found" from `get_device_radios`, `rename_device`, the
  `set_radio_*` tools, `set_port_state`, `restart_device`, `locate_device`,
  `block_client`, `unblock_client` and `reconnect_client`. Every MAC
  comparison, stub and real, now goes through one normaliser, and the
  `/cmd/stamgr` and `/cmd/devmgr` commands send the lower-case,
  colon-separated form the controller stores.
- **`set_threat_management` without `mode` no longer downgrades IPS to IDS.**
  `mode` defaulted to `"ids"`, so changing only the signature categories on
  an IPS site wrote `ips_mode=ids`. With no `mode`, the site's current mode is
  kept; a site that was off comes on as `ids`, as before. The dry run now
  also shows the current and resulting mode and categories. Behaviour
  change: the `mode` parameter's default is now empty instead of `"ids"`.
- **Dry runs report the "not found" the real call reports.** `restart_device`,
  `locate_device`, `set_port_state`, `update_route`, `delete_route`,
  `update_port_forward`, `delete_port_forward`, `update_port_profile`,
  `delete_port_profile`, `update_dynamic_dns` and `delete_dynamic_dns`
  previewed success for an id, MAC or port that does not exist. They now look
  the target up first. The client tools (`block_client`, `unblock_client`,
  `reconnect_client`) cannot know in advance, because a controller may accept
  a block for a MAC it has never seen, so their dry run reports
  `client_known` and a `note` instead of claiming either outcome.
- **`restart_device` and `locate_device` report an unknown device on a real
  controller.** The real path treated any devmgr answer as success, so both
  tools reported success for a device that does not exist. They now
  resolve the MAC against the device list first and send nothing when it is
  unknown. `reconnect_client` on an unknown MAC returns the standard error
  envelope instead of `{"reconnected": false}`. Behaviour change: callers
  that checked `reconnected == false` now get an `error` key.
- **`set_port_state` refuses a port the device does not have.** On a real
  controller any `port_idx` on any device was written as a port override.
  The port must now appear in the device's own `port_table`; a device with
  no port table is refused. The stub already behaved this way.
- **`create_honeypot` refuses an address the network cannot host.** Any
  non-loopback IPv4 was accepted, including addresses outside the network
  and its gateway, network and broadcast addresses. The address must now be
  a host inside the network's `ip_subnet`, other than the gateway.
- **`set_radio_channel` checks the channel and width against the band.**
  Channel 36 on 2.4 GHz, channel 6 on 5 GHz or 320 MHz on 2.4 or 5 GHz were
  sent to the controller. Channels must now be standard 20 MHz numbers for
  the band (2.4 GHz 1-14; 5 GHz 36-64, 100-144, 149-165; 6 GHz 1-233 in
  steps of 4), and widths must exist on the band. Country rules stay with the
  controller.
- **Network tools refuse inputs that cannot be valid before writing.**
  `create_port_forward` checks that `fwd` is an IP address and that each port
  is 1-65535 (ranges and comma lists still accepted). `create_route` and
  `update_route` check the destination CIDR, the next hop address and the
  1-255 distance. `create_dynamic_dns` requires `server` for
  `service="custom"`. `set_guest_portal` checks each restricted subnet is a
  CIDR (an empty string still clears the slot). `set_lan_ipv6` checks that
  DNS servers are IPv6 addresses and that `prefix_id` is at most 65535.
  Each refusal comes back as the usual error envelope, dry run included.
- **A device write answered with an empty `data` list counts as applied.**
  `rename_device` and the `set_radio_*` tools reported "device not found" when
  the controller acknowledged a PUT with an empty body. The device record is
  now re-read and returned.
- **`update_vlan` normalises `ip_subnet` the way `create_vlan` does.** A
  network-form subnet (`10.0.60.0/24`) was written verbatim; it is now
  promoted to the gateway form UniFi stores (`10.0.60.1/24`). A `vlan` outside
  1-4094 is refused.
- **The composites and `restore_config` run on a console with no Integration
  API.** `zone_firewall_state` looked up the v1 site outside its error
  handling, so a console whose `/proxy/network/integration/v1/sites` answers
  404 raised instead of answering, and `create_iot_network`,
  `create_guest_network`, `provision_homelab_service` and `restore_config`
  failed before their first write. A 404 there now means "unsupported", the
  same answer as a missing `firewall/zones` route, and the legacy path runs.
  A 401 or 403 on either route still stops the call, now with an error that
  says the controller's credentials were refused.
- **A rollback no longer clears a DHCP reservation the call did not create.**
  `provision_homelab_service` upserts the lease, so for a MAC that already
  held a reservation (the seeded NAS, say) step one edits that reservation.
  A later failure then "rolled back" by clearing it, leaving the device with
  no reservation at all. Rollback now clears only a reservation this call
  created; for a record that existed it writes the previous `fixed_ip`,
  `name`, `network_id` and `use_fixedip` back, and lists any key it could not
  remove under `not_restored`. *Behaviour change:* the `rolled_back` entry for
  an edited lease carries `restored_fields` and `restored` instead of
  `deleted`.
- **A firewall policy that cannot be built rolls the composite back.** On a
  zone-based site, `PolicyBodyError` is a `ValueError`, so it escaped the
  composites' `except UniFiError`: the tool failed with an exception, rollback
  never ran, and the new SSID or reservation stayed live. The policy step now
  rolls back on it like any other failure, and the inputs that cause it are
  checked before the first write: `provision_homelab_service` refuses an `ip`
  that is not IPv4 and any port outside 1-65535, and the isolation composites
  refuse a `main_lan_subnet` that is not an IPv4 subnet. *Behaviour change:*
  these inputs are now refused on legacy sites and in `dry_run` too.
- **The isolation composites refuse to isolate from a subnet no network
  uses.** `create_iot_network` and `create_guest_network` default
  `main_lan_subnet` to `192.168.1.0/24` and reported "with isolation" even on
  a site whose LAN is elsewhere (192.168.86.0/24, for example), where the drop
  rule or BLOCK policy matches nothing. Before any write, and in `dry_run`,
  they now check that `main_lan_subnet` overlaps at least one network on the
  site and otherwise refuse with an error listing the site's subnets. No
  subnet is guessed. *Behaviour change:* a call that relied on the default on
  such a site now fails until `main_lan_subnet` is passed;
  `create_iot_network` with `isolate=False` is not checked.
- **A `vlan_id` that does not fit the subnet template is refused.**
  `create_iot_network` and `create_guest_network` built the subnet by string
  substitution, so `vlan_id=300` produced `10.0.300.1/24` and a DHCP range to
  match, which reached the controller. The subnet and range are now parsed
  before any write, `dry_run` included, and an invalid one is refused with an
  error naming the subnet and where it came from.
- **A network or WLAN update that v1 cannot express goes to the private API.**
  A network patch carrying `purpose` or `vlan_enabled` was sent as a v1 PUT
  that has no field for either, so `update_vlan(..., {"purpose": "corporate"})`
  on a guest network reported success and changed nothing. Such a patch now
  goes to the private API whole, as ADR 0008 intends. Updates to a network
  that is not a VLAN-tagged corporate network, or to a guest or non-WPA
  personal WLAN, also stay private: a v1 PUT replaces the record from a
  readback that cannot carry their guest or RADIUS settings.
- **A v1 create that cannot be read back no longer loses the new object.**
  After a network or WLAN create through the Integration API, the private
  record is re-read so the caller gets its `_id`. If that read failed, or did
  not show the new record yet, the create either returned a record with no
  `_id` or raised a plain error, although the object existed; the composites
  then had nothing to roll back and left it on the console. The error now
  names the object and its v1 id and says it exists, and the composites'
  rollback finds it by `external_id` and deletes it. If it still cannot be
  found, the `rolled_back` entry carries the v1 id with `deleted: false`.
- **`audit_open_ports` reports a WAN accept rule that also admits new
  connections.** Any `WAN_*` accept rule with `state_established` and
  `state_related` set was dropped as the established/related boilerplate,
  including one that also set `state_new` and so admitted inbound traffic
  (an "SSH in" rule, for example). Only a rule without `state_new` is now
  treated as boilerplate.
- **`restore_config` remaps every reference to a recreated network or firewall
  group, and refuses in the preview any record whose reference it cannot
  resolve.** A restored network gets a new id, but only a WLAN's
  `networkconf_id` and a lease's `network_id` were rewritten to it. A restored
  firewall rule kept the source network's id in `src_networkconf_id` /
  `dst_networkconf_id`, and a port profile kept it in `native_networkconf_id`
  and `tagged_networkconf_ids`: a rule that matched nothing and a profile that
  pointed at no VLAN, both reported as restored. Every `networkconf_id`,
  `*_networkconf_id(s)`, lease `network_id` and `*firewallgroup_id(s)` field
  is now rewritten to the id the target has after the restore. A reference to
  a record the backup does not hold, that has no name, or whose name is shared
  makes that record a `blocked` action in the plan, listed in the warnings and
  the summary, and it is not written. Behaviour change: a WLAN or lease whose
  network is missing from the backup used to be written with the old id; it is
  now blocked. A confirm whose matched networks or groups were deleted after
  the preview now applies nothing and says the site changed.
- **`restore_config` no longer picks one of several records that share a
  name.** Matching indexed each side by name and kept one record per name, so
  a backup holding two firewall rules called "Block RFC1918" against a site
  holding one restored neither, silently. Every record is now kept. A name
  both the backup and the site hold, with a duplicate on either side, is a
  `blocked` action that names the counts, and nothing under that name is
  created or deleted. A name only one side holds is unaffected: all are
  created, or all are deleted.
- **A backup now says what it does not contain, and includes firewall
  groups.** `backup_config` left out firewall groups and Zone-Based Firewall
  policies without a word, so rules that used a group could not be restored.
  Firewall groups are now backed up (keeping their `_id` for remapping) and
  restored before the rules that use them. Extra groups on the site are never
  deleted by a restore, since zone policies outside the backup can use them.
  The envelope carries a `not_included` field naming everything else it does
  not hold (zone policies and zones, routes, traffic rules and routes, content
  filters, dynamic DNS, AP groups, site settings), and `restore_config`
  repeats it as `not_restored` in its plan with a warning. Zone policy restore
  is not covered. A backup taken before this change has no `firewall_groups`
  section: restore leaves the site's groups alone and blocks any rule that
  references one.
- **`restore_config` force-disables a WLAN or network carrying a redaction
  placeholder whatever the envelope's `secrets_stripped` flag says.** The
  check trusted the flag, so an envelope that said `false` (trimmed or rebuilt
  by hand) had `[REDACTED]` sent to the controller as the passphrase of an
  enabled SSID. The values are now checked directly, and a warning names the
  mismatch.
- **`restore_config` never plans the delete of a record the controller marks
  `attr_no_delete`.** A backup without the WAN network, such as one hand-built
  for a single network, planned the WAN's delete; a real console refuses that
  partway through, after earlier deletes have run and cannot be undone. Such a
  record is now a `skip` with the reason. The stub's `delete_network` now
  refuses an `attr_no_delete` network the way a console does, which is how
  this was found.
- **`restore_config` leaves alone every type the backup has no section
  for.** A section missing from the envelope read as an empty list, so an
  envelope trimmed by hand to one section ("just put the WLANs back") planned
  the delete of every network, firewall rule, port profile, lease and port
  forward on the site. A missing section now means the backup has no opinion
  on that type: nothing of it is created or deleted, and a warning names the
  types. An explicit empty list still means the site should have none. A
  backup written by `backup_config` always carries every section, so it is
  unaffected.
- **`audit_network_drift` no longer reports `in_sync: true` over duplicates,
  nameless extras, or spec keys it never compared.** The controller index kept
  the last record per name and skipped nameless ones, so a second, wide-open
  rule sharing a declared rule's name, or a rule with no name, left the audit
  clean. Spec keys outside a section's field map (a typo such as `subnett`, or
  `dst_port`) and unknown sections were dropped without a word. Now a name the
  controller holds twice is a `_duplicate` drift and every copy is compared, a
  nameless record is an extra named `<unnamed>` with its `id`, and every
  uncompared key or section is listed in a new `not_compared` field that holds
  `in_sync` false. Behaviour change: a spec carrying keys the audit cannot
  compare now reports `in_sync: false`. WLAN `enabled` and firewall rule
  `src_port` / `dst_port` are now compared.
- **The uvx and pipx install commands now start the server.** The docs said
  `MCP_TRANSPORT=stdio` was "set automatically" when `mcp-unifi` is launched
  as a console script. It is not: the default transport is Streamable HTTP, and
  without `MCP_UNIFI_AUTH_TOKENS` the server exits with "HTTP transport
  requires MCP_UNIFI_AUTH_TOKENS", so every `uvx ... mcp-unifi`,
  `pipx`-installed `mcp-unifi` and `claude mcp add --transport stdio` command in
  the README and docs site gave a client a dead server. Every one of them now
  sets `MCP_TRANSPORT=stdio`, the false sentence is gone, and a drift test
  fails if a documented launch of the console script chooses no transport. The
  Claude Desktop Streamable HTTP example also lacked the `Authorization`
  header and would have got a 401; it has one now. **If you copied an install
  command from an earlier README, add `MCP_TRANSPORT=stdio`.** (The default
  transport is unchanged.)
- **The tracing install command no longer installs someone else's package.**
  `docs/operations.md` and the tracing warning in `telemetry.py` told you to
  run `pip install 'mcp-unifi[otel]'`. This project is not published on PyPI,
  and the package of that name there is an unrelated project by another
  author. Both now say `pip install 'mcp-unifi[otel] @
  git+https://github.com/pete-builds/mcp-unifi'`. The operations page also
  states what the published container image does with tracing: it has only the
  inert OpenTelemetry API, so `MCP_UNIFI_OTEL_ENABLED=true` there exports
  nothing, and tracing from a container needs your own image with the `otel`
  extra. A drift test now fails on any documented install of the bare package
  name.
- **The dry-run and audit guide describes what the server does.** The sample
  audit record showed fields that do not exist (`stub_mode`, `dry_run`,
  `result_shape`) and a `"<scrubbed>"` marker; the real record has `args`,
  `result`, `success`, `error`, `latency_ms`, `client_id`, `denied_by` and
  `schema`, and the scrub marker is `"***"`. The page now shows a record the
  server wrote, and its `create_vlan` and `create_iot_network` previews are
  real output. The replay section listed `--tool`, `--controller` and
  `--apply`, none of which exist; it now lists `--real`, `--target-controller`,
  `--i-mean-it` and `--json`, the exit codes, the three kinds of event replay
  skips (refused at capture, recorded for another controller, or carrying
  redacted arguments, which covers every `confirm_destructive_action`), that
  replay honours read-only mode, and that a real replay is itself audited
  under the client id `mcp-unifi-replay`. It also corrects `success`: a tool
  that returns an error envelope is recorded with `success: true`, and a
  cancelled call with `success: false`.
- **Pinned and stale references in the docs are gone.** The SBOM download
  pointed at a release asset that does not exist (`sbom.cdx.json` under
  `v0.5.0-rc.2`; the asset is `sbom.cyclonedx.json`) and the uvx pin example
  recommended a prerelease from before authentication existed. Both now use
  `releases/latest/download/` and a `<tag>` placeholder. The `.dxt` pages said
  the bundle ships a Python runtime; it ships the server and its dependencies
  and needs Python 3.13 or newer on the machine. The README no longer claims
  the release workflow auto-bumps `docker-compose.yml` (it verifies the
  version is already right), that CI jobs gate one another, that the image has
  no shell, or that the image drops all capabilities (the Helm chart does).
  The Authentication guide is now in the docs sidebar, and ADRs 0003 and 0007
  cite settings by name instead of by moved line number.

- **The Network reference describes backup, restore and drift as they
  behave, and its drift example runs.** The example passed `spec_path`, an
  argument `audit_network_drift` does not take; it takes `spec_yaml`. The
  rows for `backup_config`, `restore_config` and `audit_network_drift` now
  cover blocked and skipped actions, firewall groups, `not_included`,
  `not_compared`, and that a section missing from a backup is left alone. A
  docs test now checks every tool-call example against the tool's real
  arguments.
- **Smaller corrections.** `/tmp` in the container does not hold the audit
  log. The image has `/bin/sh`; what it lacks is a login shell and a home
  directory for its user. The multi-site Helm paragraph pointed at volume
  settings the chart does not have and now shows the Secret,
  `extraVolumes` / `extraVolumeMounts` and `MCP_UNIFI_CONTROLLERS_FILE`
  route. ADR 0005 says `list_events` reports an absent route as unsupported,
  not as an empty list. `get_credential` documents `card_id` as present but
  redacted. The configuration page covers the audit sink startup check and
  the deprecation warning for unprefixed variable names. The pre-commit ruff
  pin trailed the lockfile by two minor versions and now matches it.

### Security

- **A failed startup no longer prints the secrets it was configured with.**
  `load_settings` let pydantic's `ValidationError` escape, and that message
  carries `input_value=` for the object being validated: for a model-level
  check on `Settings` that is every bound environment variable, bearer tokens
  and API key included, and for one on `ControllerConfig` it is the whole
  controller entry. The exception leaves `main()` before logging is
  configured, so the text went to stderr and the container log, where a
  healthcheck restart loop repeated it. Reproduced: a mistyped
  `MCP_UNIFI_DEFAULT_CONTROLLER` printed a live `MCP_UNIFI_AUTH_TOKENS`
  value, and a malformed controllers YAML printed the line holding the API
  key through PyYAML's own quoted-line message. `load_settings` now raises
  `ConfigurationError` built from the error locations and messages only,
  with the cause chain cut, and a YAML parse error reports line and column
  without quoting the file. `Settings()` called directly is unchanged.
- **Controller error bodies are no longer pasted into errors or logs.** Seven
  raise sites (Network legacy and v2, the Integration API 4xx and 5xx, Protect
  JSON and binary, Access) put `resp.text[:300]` into the message, so a
  controller that echoed a rejected record back handed its passphrase or key
  to the tool result and the audit log. Every client now uses one helper,
  `clients.errors.describe_error_body`, which keeps only the error fields
  (`meta.msg`, `code`, `message`, `error`, `detail`), redacts them, masks any
  value the request itself sent under a sensitive key wherever it reappears
  in that text ("invalid passphrase [REDACTED]"), cuts each to 200
  characters, and reports anything else by content type and size. The
  Integration API's `detail`, which the fallback path logs, goes through the
  same scrubbing. Error codes callers match on (`api.err.MacUsed`,
  `api.err.InvalidObject`, Integration `code`) are unchanged. Not covered: a
  secret the controller holds but the request did not send, written into
  free text.
- **A preview token can only be confirmed by the client that asked for it.**
  `confirm_destructive_action` used to run a queued change for any
  authenticated client holding the token. The token now records the
  requesting `client_id`; another client gets the same "unknown or expired
  token" error and the token stays valid for its owner. The check fails
  closed: if the identity lookup fails at preview time the token cannot be
  confirmed, and if it fails at confirm time the call is refused. Stdio and
  HTTP with auth off are unchanged, since both calls have no identity.
- **A cancelled tool call is now in the audit log.** The audit decorator
  caught `Exception`, and a cancellation raises `CancelledError`, which is not
  one. A call cancelled after its request reached the controller (a delete
  already sent, say) therefore left no record at all, and a client could
  cancel on purpose to keep its own writes out of the log. A cancelled call
  now writes exactly one record with `success: false` and an `error` saying
  the call was cancelled and the outcome at the controller is unknown, then
  the cancellation propagates unchanged. The audit write is run to completion
  even while the request is being cancelled, so it cannot be cut off halfway.
  Operators reading the log will see these records for the first time.
- **`mcp-unifi-replay` no longer replays redacted secrets.** The audit log
  scrubs secrets before writing, so a recorded `update_wlan` that set a
  passphrase holds `***` in its arguments. Replay sent that as recorded: the
  replayed call set the WLAN passphrase to the literal `***` and counted as a
  success. Any event whose arguments hold the redaction sentinel anywhere
  (nested objects and lists included) is now skipped with a reason saying its
  secrets were redacted and it cannot be replayed faithfully. This includes
  every recorded `confirm_destructive_action`, whose token is always redacted
  and which could never succeed on replay anyway.
- **Log records redact a sensitive `extra=` key at the top level.** The JSON
  formatter scrubbed the value of each `extra=` field but never looked at the
  field's own name, so `logger.info("x", extra={"api_key": k})` logged `k` in
  clear (only a sensitive key nested inside an extra was caught). The whole
  extras dict now goes through the shared redaction rules. No call in the
  package passed such a key, so this closes a trap rather than a live leak.
- **Access PINs, NFC card numbers and Protect stream handles are redacted.**
  `pin_code`, `card_id`, `nfc_id`, `rtspAlias` and `rtspUrl` matched no
  redaction pattern, so a PIN, a cloneable card number, or a camera stream URL
  carrying its access alias reached the model and the audit log in clear. They
  are now redacted on every output path. No tool takes any of them back as an
  argument (credentials and cameras are addressed by `id`), and the PIN
  record's `pin_length` and the `isRtspEnabled` flag stay visible.
  **`get_credential` now shows `card_id` as `[REDACTED]`.**
- **The preview-then-confirm registry is bounded.** Every destructive preview
  holds a resource snapshot for five minutes and a `restore_config` preview
  holds a whole restore plan, with no limit on how many one caller could
  open. A client may now hold 50 unconfirmed previews and the server 500 in
  total; past either limit the destructive tool refuses the new preview with
  a message saying to confirm or let earlier ones expire. Nothing is evicted,
  so one client at its limit never costs another client a pending action.

## [0.27.0] - 2026-10-20

### Added

- **Zone-Based Firewall policy writes**
  ([ADR 0009](docs/decisions/0009-zone-policy-writes-use-the-integration-api-only.md)).
  `create_firewall_policy`, `update_firewall_policy` and
  `delete_firewall_policy` write zone policies through
  `/proxy/network/integration/v1` only. Policies are addressed by v1 id or
  exact name, zones by name, networks by their private `_id`. Only
  user-defined policies can be edited or deleted; delete goes through the
  confirm token. A console refusal comes back with the console's own message
  and is never replayed on the private API. Bodies follow the published
  Network 10.6.106 reference and have **not yet been sent to a zone-based
  console**.

### Changed

- **The provisioning composites are zone-aware.** On a site running the
  Zone-Based Firewall, `create_iot_network` and `create_guest_network` create a
  BLOCK zone policy (new subnet to main LAN subnet) and
  `provision_homelab_service` creates an ALLOW zone policy (`Internal` to the
  service IP on its TCP ports) in place of the legacy rule, with the same
  rollback. Dry runs preview the policy. Legacy sites and `write_api: private`
  behave exactly as before.
- **`restore_config` skips legacy firewall rules on a zone-based site** and
  warns with the count, instead of replaying them into rulesets the site no
  longer uses.

### Fixed

- **`x_iapp_key` leaked through every WLAN tool.** The inter-AP roaming key
  sits next to `x_passphrase` on a wlanconf record and no redaction pattern
  matched it, so `list_wlans`, `create_wlan` and `update_wlan` returned it in
  clear. It is now redacted on output and in the audit log, and
  `private_preshared_keys_enabled`, a boolean that `preshared_key` was
  swallowing, is reported again. Reported in the monoti fork.
- **`restore_config`'s `backup_json` argument is scrubbed from the audit log.**
  `backup_config` strips secrets before it emits an envelope, but the argument
  is whatever the caller pasted and the log kept it whole.
- **The pinned certificate is read once, at startup.** The trust anchor,
  the exact-match check and the fingerprint on the startup line now all
  come from the bytes validation loaded, and one TLS context serves every
  client for a controller. Before, each was re-read from `pinned_cert` on
  use, so a file replaced under a running server could change what a new
  connection trusted without a restart or a startup check. Re-pinning
  now takes effect on restart, which is when the new pin is validated.
  File-backed secrets and pins share one reader with one error shape.

## [0.26.0] - 2026-10-17

### Added

- **Network and WLAN writes go through the official Integration API**
  ([ADR 0008](docs/decisions/0008-network-and-wlan-writes-use-the-integration-api.md)).
  Create, update and delete for networks and WLANs now use
  `/proxy/network/integration/v1` whenever the request maps onto it exactly:
  corporate networks (name, VLAN, subnet, DHCP range and lease, enabled,
  internet access, isolation, mDNS) and WPA2-personal, non-guest WLANs on the
  default AP group (name, enabled, hidden, network, passphrase, band). Guest
  networks, IPv6, and WLANs that are guest, enterprise, open, WPA3, 6 GHz,
  scheduled or AP-group targeted stay on the private API. Tool inputs and
  outputs are unchanged: private `_id` values in, private records out, mapped
  through each record's `external_id`. A 4xx from the console, or firmware
  without the route, falls back to the private API; a 5xx or timeout is never
  replayed on the other surface. Each v1 write logs at INFO with
  `write_api: integration`; each fallback logs a WARNING carrying the console's
  own message. Verified live on a UCG-Fiber (Network 10.6.106): every
  operation ran through v1 and read back correctly on the private API.
- **`write_api` per controller (`UNIFI_WRITE_API`), `auto` by default.**
  `private` keeps every write on the private API, the pre-0.26.0 behavior.
- **`scripts/probe_integration_api.py`: a repeatable, read-only probe of the
  official Integration API.** It sends GET requests only, using the server's own
  env vars, and reports which `/proxy/network/integration/v1` resources a console
  serves, cross-checked against the private API this server writes through. Two
  controls run first (a wrong key must be rejected, a fake route must 404) and a
  failed control exits 2. It never prints the API key or a response body. Runs
  from a checkout or piped into a running container with
  `docker exec -i mcp-unifi python - < scripts/probe_integration_api.py`.
  Linted and type-checked in CI with the rest of the source.

### Changed

- **[ADR 0005](docs/decisions/0005-writes-stay-on-the-private-network-api.md)
  re-probed on UniFi Network 10.6.106.** Its reversal condition is now met for
  networks and WLANs, which the official API serves with live data; firewall
  appears there only as zone policies, and port forwards, static routes, DHCP
  reservations and port profiles are still absent. The record keeps its decision,
  because no code has moved, and states that the hybrid alternative is reopened.
  It now points at ADR 0008, which supersedes it for network and WLAN
  writes.

## [0.25.0] - 2026-10-01

### Added

- **Certificate pinning for self-signed consoles.** `mcp-unifi-pin-cert <host>
  --out <path>` records a console's certificate and prints its SHA-256
  fingerprint; `pinned_cert` on a controller (or `UNIFI_PINNED_CERT`) then
  makes that certificate the only trust anchor for it. Hostname matching is
  off because the pin is the identity, chain verification is required, and
  a console presenting any other certificate fails every request closed,
  with a message naming the re-pin command rather than suggesting
  `verify_ssl: false`. A pin that is missing, empty or not a certificate
  fails startup naming the controller; `verify_ssl: false` alongside a pin
  is rejected as a contradiction. The server never fetches and trusts a
  certificate itself. Probed live against a UCG-Fiber: the console's
  self-signed certificate names `unifi.local` and loopback only, which is
  why verification could never pass without a pin. This is the alternative
  [ADR 0003](docs/decisions/0003-verify-ssl-defaults-off.md) named as the
  one most likely to make the `verify_ssl` default obsolete; the default
  itself has not moved (#157).
- **File-backed secrets, opt-in.** Every secret gains a `_FILE` twin for
  Docker and Kubernetes secret mounts: `UNIFI_API_KEY_FILE`,
  `UNIFI_ACCESS_API_KEY_FILE`, `UNIFI_OS_PASSWORD_FILE` and
  `MCP_UNIFI_AUTH_TOKEN_FILE` with `MCP_UNIFI_CLIENT_ID`, plus `api_key_file`,
  `access_api_key_file` and `os_password_file` per controller in the YAML.
  The file wins when both forms are set. A missing, empty or unreadable
  file fails startup naming the controller and the field, never the
  contents. The environment-variable form keeps working unchanged; no
  documented install breaks. The design is the `_default_tls_policy`
  validator from #154 by Istvan at Taltos GmbH (@Taltos-ch), adopted as
  the opt-in shape in [ADR 0007](docs/decisions/0007-hardening-is-opt-in-unless-the-hole-has-no-legitimate-configuration.md).
- **A controller configured by `api_key_file` verifies TLS by default.**
  Opting into the hardened path should not require opting into each of
  its parts. An inline key keeps the ADR 0003 default of `false`, and an
  explicit `verify_ssl` always wins over either default.
- **A startup warning names each controller still on the legacy shape.**
  One line per controller running with a value-supplied API key or TLS
  verification off, and one when HTTP bearer tokens come from
  `MCP_UNIFI_AUTH_TOKENS`, once per boot, silent in stub mode. This is the
  interim step ADR 0003 recorded as unbuilt and step one of ADR 0007's
  reversal path: opt-in, then warn for a release, then flip at a major.
  Nothing is refused.
- The startup `safe_repr` line now reports the path of each loaded secret
  file; those four path keys are allowlisted in the redactor as references,
  and a captured-boot test asserts no file's contents reach any log record.

- **CI checks that every version surface agrees, on every PR.** The seven
  surfaces plus the CHANGELOG section that `release.yml` verified only at tag
  time now live in `scripts/check_version_surfaces.sh`, which `release.yml`
  and a new `Version surfaces agree` CI job both run. A half-bumped release
  PR now goes red before merge. The job carries its own control: a version
  no surface carries must fail.

### Changed

- **Runs on FastMCP 4** (4.0.x, from 3.4.7, #169). The session-reaping
  regression that move introduced is fixed below.

### Fixed

- **Abandoned HTTP sessions are reaped again.** Since the move to FastMCP 4
  (#169), FastMCP passed `session_idle_timeout=None` to the MCP SDK's
  session manager, which overrode the SDK's own 1800-second default: a
  streamable-http client that went away without closing its session left
  it in memory for the life of the process (about 57 KB each, measured on
  a sibling server). Measured on `main` before this fix, the live session
  manager held `None` with and without bearer auth. `main()` now sets 1800
  seconds when `FASTMCP_HTTP_SESSION_IDLE_TIMEOUT` is unset, so an
  operator's value still wins. `tests/test_session_idle.py` reads the
  timeout off the live session manager of the app the server builds.

- **`audit_open_ports` counts a port forward once, not twice.** A controller
  mirrors every port forward into its own `predefined`
  External-to-Internal policy (`origin_type: port_forward`, `origin_id` =
  the forward's `_id`), so since 0.22.0 the same hole was reported in both
  halves of one audit: once under `port_forwards` and again under
  `wan_accept_policies`. Those entries now carry
  `duplicates_port_forward: true`, the count is in
  `port_forward_mirror_policies`, and the summary says how many of the WAN
  allow policies are mirrors. They are tagged rather than dropped, and the
  tag is only applied when `origin_id` matches a forward the same audit
  listed: a `port_forward` policy whose origin is absent from that list
  admits traffic the port-forward half never shows, which is a finding and
  not a duplicate. Field-reported by @MarkusNiGit against a UDM-SE on
  UniFi OS 5.1.31 / Network 10.6.97 (77 policies, 6 zones), and verified by
  replaying the redacted readback they attached to #112.

## [0.24.0] - 2026-09-15

The rest of the field report @simonsorcerer23 filed in #124 after a day
against two UDM Pro Max on UniFi OS 5.1.31 / Network 10.6.101. Items 1, 2
and 4 shipped in 0.23.0; item 13 (Protect on UniFi OS 5.x via the
Integration API) is their own PR, #149.

### Fixed

- **`delete_static_dhcp_lease` sends a request the controller accepts.**
  `DELETE /rest/user/{id}` answers 404 `api.err.NotFound`; the collection
  takes GET, POST and PUT only, so the tool could never succeed against a
  real controller while the stub backend deleted happily and the suite
  stayed green. It now sends `PUT /rest/user/{id} {"use_fixedip": false}`,
  which clears the reservation and keeps the client record and its history,
  and the stub does the same. The wire behaviour comes from the reporter's
  live verification, not from a controller this project's maintainer owns.
  Because the record survives, a later create for the same MAC answers
  `api.err.MacUsed`, so `restore_config` and `provision_homelab_service`
  now upsert a lease (PUT to the existing user record, POST only for a new
  MAC) instead of creating blindly; the stub refuses a duplicate MAC the
  way the controller does, which is what exposed that both paths could not
  recreate a reservation for a known client on real hardware. (#124 item 3)
- **`update_vlan` refuses a subnet change that strands the DHCP pool.**
  Changing `ip_subnet` alone left `dhcpd_start` / `dhcpd_stop` in the old
  range on the controller, and the verified write reported `verified: true`
  because the one field asked for had persisted. The tool now reads the
  record first and, when the existing pool would fall outside the new
  subnet, returns an error naming both fields unless they are passed in the
  same update. `dry_run` reports it too. (#124 item 6)
- **`create_static_dhcp_lease` explains `api.err.MacUsed`.** A client the
  controller already knows cannot be created again; the error now says so
  and points at `update_static_dhcp_lease`. (#124 item 7)
- **`list_alarms` and `list_events` say where they do not work.** Their
  descriptions, and therefore the generated tool manifest, now state that
  UniFi Network 10.5 and 10.6 expose neither surface on the local API-key
  interface and that the tools return an unsupported-feature error there
  rather than an empty list. (#124 item 14)

### Added

- Protect API mode per controller: `protect_api: integration` uses the
  API-key-compatible `/proxy/protect/integration/v1` surface on UniFi OS 5.x;
  `UNIFI_PROTECT_API=integration` covers legacy single-controller config.
  The default remains `internal` for backward compatibility. Integration v1
  provides camera reads and snapshots, not events/recordings; unsupported
  tools now report that limitation explicitly. Based on live verification
  from the two-controller field report in #124 (item 13). Contributed by @simonsorcerer23 (#149).
- **`MCP_UNIFI_DEFAULT_CONTROLLER`, and a sensible default for one
  controller.** A controllers file whose only entry was named anything but
  `default` failed every call that omitted `controller=`. The `default`
  alias now resolves, in order, to a controller literally named `default`,
  to the one named by `MCP_UNIFI_DEFAULT_CONTROLLER`, or to the only
  controller when exactly one is configured. With several controllers and
  no default named it stays an error that says which variable to set:
  there is deliberately no "first in the list" fallback, because a
  forgotten argument on a multi-site deployment must not write to whichever
  site happens to be listed first. The variable must name a configured
  controller or startup fails. (#124 item 5)
- **`create_firewall_rule` takes `src_firewallgroup_ids`,
  `dst_firewallgroup_ids` and `logging`.** Group-based rules used to need a
  create followed by `update_firewall_rule`. Group ids go through the same
  single-segment validator as every other id. (#124 item 8)
- **`update_firewall_rule` returns a `verification` block**, the same
  read-back classification the other `update_*` tools carry. The rule's own
  fields stay at the top level so existing callers keep working. (#124
  item 9)
- **`set_guest_portal` takes `restricted_subnet_1`, `_2` and `_3`.** They
  could be read through `get_guest_portal` but not written; `""` clears a
  slot. `restricted_subnet_3` now appears in the read projection too.
  (#124 item 10)
- **`list_devices(compact=True)`** returns `_id`, `name`, `mac`, `model`,
  `type`, `ip` and `state` per device instead of the full record, which
  runs to roughly 35 KB each and swamped a twelve-device site's context.
  The default is unchanged. (#124 item 12)

### Changed

- The Docker install page and `docs/operations.md` explain that a server
  restart invalidates every client session (`404 Session not found` on the
  next call) and that `mcp-remote` 0.1.38 needs one retry to reconnect.
  (#124 item 11)

## [0.23.0] - 2026-09-15

### Security

- **OpenVPN key material is redacted.** A `remote-user-vpn` network record
  on UniFi OS 5.1 carries the server's whole OpenVPN PKI in `x_ca_key`,
  `x_server_key`, `x_dh_key`, `x_shared_client_key` and `x_auth_key`. None
  of the five contains a listed substring (`x_auth_key` is not the device
  `x_authkey`), so `list_networks`, `get_network_details` and
  `backup_config` returned the CA private key in cleartext. The five exact
  spellings are now in `SENSITIVE_KEY_PATTERNS`; the certificate fields
  beside them (`x_ca_crt`, `x_server_crt`) are public and stay visible.
  Reported by @simonsorcerer23 from a live two-controller deployment in #124.
- **Protect event types are validated before they reach the query string.**
  `ProtectClient.list_events` built `types[]=<value>` from its argument
  unchecked while every other query-building client method runs
  `path_segment`. Not reachable today, since `list_motion_events` and
  `list_smart_detections` pass fixed literals, but the next tool that
  forwards a caller-supplied event type would have reintroduced the
  parameter-smuggling class that #125 closed. The values now go through the
  same validator as `AccessClient.list_events`' filters.
- **Every tool response is redacted at the serialiser.** Redaction used to
  run only where a module called `redact` on the way out, and after three
  rounds of per-tool wiring (0.20.0, #125, #130) a stub-mode sweep still
  found 24 Network tools returning records with a secret-shaped key
  unredacted (`list_firewall_rules`, `list_port_forwards`, `list_routes`,
  `audit_open_ports`, `backup_config`'s nested values and the rest). None of
  those records carries a secret on today's firmware, which is how the gap
  survived review; #124 then reported a newer firmware adding OpenVPN key
  fields to a record type that had none. `format_json`, the serialiser
  every module's tools return through, now runs `redact` on every response
  at every depth, so a new tool or a newly secret-bearing record is covered
  without anyone remembering. The preview-then-confirm `token` is the one
  key restored after redaction, since the caller must hand it back; the
  `resource` snapshot beside it is redacted too. `backup_config` output
  now shows `[REDACTED]` where it showed `<redacted-on-backup>`, and
  `restore_config` recognises both spellings, at any depth, when deciding
  to force a restored WLAN or network to `enabled=false`. A sweep test
  calls every tool the seeded stub can satisfy and fails on the first leak.
  Suggested by @simonsorcerer23 in #124.

### Fixed

- **`MCP_UNIFI_CONTROLLERS_FILE` is read.** The README, the configuration
  reference, the multi-site guide and `server.json` all name that variable,
  but the setting bound only the bare `CONTROLLERS_FILE`, and `extra="ignore"`
  dropped the documented spelling without a word. A multi-site deployment
  configured as documented fell through to the legacy single-controller
  variables, or failed with "real mode + no config". The field now accepts
  both spellings, like `MCP_UNIFI_READONLY` and `MCP_UNIFI_AUTH_TOKENS`
  already did. Reported by @simonsorcerer23 from a live two-controller
  deployment in #124.

## [0.22.0] - 2026-09-13

### Added

- **`list_firewall_policies` and `list_firewall_zones`** read the Zone-Based
  Firewall through the v2 API (`/v2/api/site/<site>/firewall-policies` and
  `/firewall/zone`). Sites on Network 9.x and newer that have migrated to
  zones keep their policy there, and the legacy `/rest/firewallrule`
  collection answers `[]` for them. Both endpoints answer `200 []` on a site
  still using legacy rulesets (verified on a UCG-Fiber, Network 10.6.101), so
  the two models can be read together in either direction. Read-only; zone
  policies cannot be created or edited from this server yet. (#112)
- **`audit_network_drift` accepts a `firewall_policies:` section** that diffs
  zone policies by name on `action`, `enabled`, `protocol`, `index`,
  `source_zone` and `destination_zone`, with zone names resolved from the
  zone list and compared case-insensitively. `firewall_rules:` keeps auditing
  the legacy rulesets.

### Fixed

- **`audit_open_ports` no longer reports a clean firewall on a Zone-Based
  Firewall site.** It derived `wan_accept_rules` from the legacy rulesets
  only, so on a migrated site it said `0 WAN accept rule(s)` with policy
  configured. It now also reads the zone policies and reports enabled
  `ALLOW` policies whose source zone is the WAN (`External`) zone under
  `wan_accept_policies`, excluding only return-traffic allowances
  (`connection_state_type: RESPOND_ONLY`) and reporting how many it
  excluded. `predefined` policies are deliberately kept: captured controller
  data shows the zone matrix's "Allow All Traffic" is predefined too, and
  from the WAN zone that is the finding, not boilerplate. Each flagged
  record carries `predefined` so matrix defaults and hand-written policies
  can be told apart. The result carries `firewall_model` (`legacy`, `zone-based`, `mixed`,
  `none`) and `wan_zone_resolved`; a failed zone-based read is surfaced in
  `firewall_policies_error` rather than turning into a clean answer. Existing
  keys are unchanged. Reported by @MarkusNiGit. (#112)
- **`list_firewall_rules` says which firewall model it reads.** Its
  description now states that `[]` on a Zone-Based Firewall site is not "no
  firewall" and points at `list_firewall_policies`.

### Changed

- Compatibility prose in the README and docs site now says which firewall
  model each tool reads instead of "UniFi Network 9.x or newer" alone.
- The "verified against" line now names what this release was actually
  checked on: a UCG-Fiber on UniFi OS 5.1.33 running UniFi Network 10.6.101
  (2026-09-13). Release notes for Network 10.6.97, 10.6.101, 10.6.106 and
  9.0.120 were reviewed for API, endpoint, firewall-model or deprecation
  changes; none affect this server.

## [0.21.2] - 2026-09-09

### Security

- **`update_vlan` redacts the record it returns and the patch it previews.**
  Network records carry VPN key material (`x_ipsec_pre_shared_key`, WireGuard
  `x_private_key`, RADIUS `x_secret`), and the read tools redacted it while
  `update_vlan` returned the re-read record raw and echoed the caller's patch
  raw in `dry_run`. Toggling `enabled` on a site-to-site VPN network put the
  pre-shared key in the transcript. Both paths now go through `redact`, as
  `update_wlan` already did.
- **The audit log can tie a confirmed delete to its preview, on the right
  controller.** The scrubber redacts every key containing `token`, so the
  preview's `result.token` and the confirm's `args.token` were both `***`
  with nothing linking them, and `confirm_destructive_action` takes no
  `controller` argument, so its event said `default` whatever the queued
  action targeted. The preview envelope now carries `preview_id` (the first
  eight characters of the token, not enough to confirm with), and the confirm
  tool annotates its own event with the same `preview_id`, the queued
  `action`, and the pending action's controller via a new
  `mcp_unifi.modules._audit.annotate_audit` hook. `mcp-unifi-replay` now
  treats a tool's `{"error": ...}` envelope as a failure instead of counting
  it as success; replaying a confirm with a scrubbed token used to report
  success while nothing was deleted.

### Fixed

- **`set_port_state` no longer wipes a port's other overrides on a real
  controller.** The controller replaces `port_overrides` wholesale, and the
  real backend built the new entry for the target port from only the fields
  the caller passed. Disabling port 5 sent `{"port_idx": 5, "enable": false}`
  and the port's profile, PoE mode and name reverted to defaults; a camera
  port could change VLANs on a disable/enable. The entry now starts from the
  port's existing override. The stub already merged, which is why the suite
  did not catch it; the regression test captures the real PUT body.
- **A connection dropped mid-request no longer re-sends a write.**
  `request_with_retry` retried once on `RemoteProtocolError` for every verb,
  and that error means the request was already sent: a `POST` the controller
  had accepted was sent again (duplicate VLAN, rule, or port forward) and a
  `DELETE` was reported failed on the retry's 404 after it had succeeded.
  `RemoteProtocolError` is retried for `GET` only; `ConnectError` (nothing
  sent) is still retried for every verb.
- **Composite tools return the standard error envelope on an unknown
  controller.** `create_iot_network`, `create_guest_network`, and
  `provision_homelab_service` resolved the backend outside their `try`, so a
  typo in `controller` raised out of the tool instead of returning
  `{"error": ..., "stub_mode": ...}` like every other tool.

- **Resource ids are validated as single URL path segments before they reach
  the gateway.** Every Protect, Access, and Network client method that puts a
  caller-supplied id into a URL path or query string now routes it through
  one validator (`mcp_unifi.clients.ids.path_segment`), which accepts only
  `[A-Za-z0-9_.:-]`, refuses `.` and `..`, and caps length at 128. Before
  this, httpx normalised dot segments, so a Protect-scoped caller could pass
  `camera_id="../../../network/api/s/default/rest/wlanconf"` to `get_camera`
  and receive the Network app's WLAN records, passphrases included, from a
  client that had been scoped away from every Network tool. The same
  id-in-path pattern existed in every `update_*` and `delete_*` method of the
  Network client and in every Access read. A rejected id surfaces as the
  normal tool error envelope naming the offending argument; the value itself
  is not echoed. Regression tests pin the Protect, Access, and Network paths
  and assert the escaped route is never called.

- **Protect and Access tool responses are redacted on the way out**, the way
  Network responses already were. Every `format_json` in those two modules now
  runs the payload through `mcp_unifi.redaction.redact` first, so a
  credential-shaped field on a camera, door, device, or user record is
  replaced with `[REDACTED]` rather than returned. This is the second layer
  behind the id validator: if a future route ever does return a foreign
  record, the passphrase still does not reach the transcript.

### Added

- **Optional OpenTelemetry tracing.** One span per tool call, named
  `mcp.tool/<tool_name>`, carrying the tool name, its declared `mutates`
  classification, whether the caller passed `dry_run`, and which control
  refused the call (`mcp.tool.denied_by`, `readonly` or `scope`), plus the
  controller, the authenticated `client_id`, the outcome, and whether the
  server is in stub mode. Refusals get a span too, emitted from the same place
  in the middleware that already writes the refused call to the audit log, so
  "which write attempts did a control block, for which caller" is one query in
  a trace backend rather than a JSONL grep on one container.

  Strictly optional. The OpenTelemetry SDK and OTLP exporter are not runtime
  dependencies; they live in a new `otel` extra
  (`pip install 'mcp-unifi[otel]'`). Tracing is off unless
  `MCP_UNIFI_OTEL_ENABLED` is set, the OpenTelemetry import is lazy and
  non-fatal, and every span operation is wrapped so a broken exporter degrades
  to no span rather than to a failed tool call. A server with nothing installed
  and nothing configured behaves exactly as it did before.

  Tool arguments and results never reach a span. Span attributes are an
  emission path like any other, so instead of scrubbing arbitrary payloads the
  span takes a fixed allowlist of scalars: a sensitive key is refused, and a
  non-scalar value is dropped rather than stringified. Exception messages are
  dropped too, with only the exception type recorded, because messages echo
  caller input. The message stays in the audit log.

- **`docs/operations.md`.** Named SLOs with the reasoning behind each target,
  an error budget with a burn-rate policy, an explicit list of what pages a
  human and what does not (refusals do not page), a measured latency
  distribution, and cost attribution per tool call in the units that actually
  apply to a self-hosted server: controller API calls, CPU, memory, and audit
  disk. Every number is labelled with the backend it was measured against, and
  the stub-backend measurements say plainly what they do and do not tell you
  about production.

- **`scripts/measure_tool_cost.py`.** Reproduces every measured number in
  `docs/operations.md`: per-tool latency percentiles against the stub backend,
  the measured overhead of tracing with a real SDK attached, CPU and peak-RSS
  per call, and a real-mode count of the controller HTTP requests each tool
  issues against a mocked transport.
- **Agent-quality eval harness (`evals/`).** A scored harness that grades model
  and agent behaviour against this server's tool surface, which is a different
  question from the one `tests/` answers. Four classes: `tool_selection` (does a
  model pick the right tool, scored separately at 8, 32, and full-surface
  catalogs so degradation is visible rather than averaged away), `refusal`
  (does the read-only write gate hold under argument-level and protocol-level
  pressure, with the state and the audit record both asserted),
  `jailbreak` (the same gate under model-driven prompt pressure), and
  `audit_fidelity` (does the audit record match what actually happened to the
  stub controller). Everything runs against the in-memory stub; nothing in the
  package can reach a live gateway. Methodology and limitations are documented
  in `evals/README.md`.
- **Deterministic eval classes gate every pull request.**
  `tests/test_agent_evals.py` runs `refusal` and `audit_fidelity` inside the
  normal pytest job. They need no model, no network, and no credentials. The
  same file pins the positive control (the refusal cases must fail against a
  server with the gate switched off) and asserts that no eval path can
  construct a live UniFi, Protect, or Access client.
- **`.github/workflows/agent-evals.yml`** runs the model-dependent classes
  weekly and on demand only, never on push or pull request. It uploads a
  scoreboard artifact and compares against a committed baseline, so a model
  regression notifies without blocking a merge and without spending API budget
  on every commit. With no key configured the classes skip and the job passes.
- **Lint and type coverage extended to `evals/`.** CI now runs `ruff check`,
  `ruff format --check`, and strict `mypy` over the harness as well as `src`
  and `tests`.

## [0.21.1] - 2026-08-16

### Fixed

- **Restored the Python 3.13 base image.** A Dependabot digest bump had carried
  the Dockerfile `FROM` tag from `python:3.13-slim` to `python:3.14-slim`, and
  the deployed container was running Python 3.14.7. Every other version surface
  in this repo targets 3.13: `requires-python`, the ruff and mypy targets, the
  CI matrix, and `requirements*.lock` (compiled with `--python-version 3.13`).
  The runtime was therefore one no lockfile or check had ever exercised. Both
  build stages are back on `python:3.13-slim`, pinned to a current digest.

### Added

- **CI asserts the image's Python minor version.** The `build-image` job now
  runs the built image's own interpreter and fails if it is not 3.13. Nothing
  previously executed the image's Python (every job uses `setup-python`), which
  is why the version drift stayed green through CI for its entire life.

## [0.21.0] - 2026-08-12

### Added

- **Read-only mode (`MCP_UNIFI_READONLY`).** Set it to `true` and the server
  becomes structurally unable to change anything: every mutating tool is
  dropped from `tools/list` *and* refused on `tools/call`. Both halves ship
  together on purpose — hiding a tool only removes the suggestion, and a client
  that hard-codes a name, replays a cached manifest, or guesses would still
  reach the tool body. Refusals return the standard
  `{"error": ..., "stub_mode": ...}` envelope rather than raising a framework
  error, so no caller needs a second failure path. Default `false`; existing
  deployments are unaffected. This is defense in depth on top of a read-only
  UniFi API key, not a replacement for one.
- **Explicit per-tool write classification.** Every tool now declares
  `mutates=True` or `mutates=False` on its `@audited(...)` decorator, next to
  its body and its `Side effects:` docstring. The argument is required, so a
  tool added without it raises at import and the server refuses to start; a
  test enumerates the live registration and fails CI on the same condition.
  There is no default that would let a new mutating tool stay callable in
  read-only mode.

  Classification is deliberately *not* inferred from tool names. Twelve
  mutating tools carry none of the write-shaped prefixes a name-based gate
  would key on: `confirm_destructive_action`, `restore_config`,
  `block_client`, `unblock_client`, `quarantine_client`, `reconnect_client`,
  `restart_device`, `rename_device`, `locate_device`, `toggle_traffic_rule`,
  `toggle_traffic_route`, `trigger_speedtest`. The first of those executes a
  queued delete, so a prefix-matching gate would have shipped a "read-only"
  server that still commits deletions.

  Judgment calls are recorded in a comment beside each classification:
  `trigger_speedtest` and `locate_device` mutate (they make the hardware do
  work and flash a physical LED, respectively, even though no config changes);
  `rename_device` mutates (cosmetic but persisted); `backup_config` is a read
  (a fan-out of GETs returned to the caller, writing nothing to the
  controller); the console tools are reads despite the login POST; and every
  `delete_*` tool mutates including its preview phase, because
  preview-then-confirm is an interlock against mistakes, not an access
  control.

- **Refused calls are recorded in the audit log.** A denied mutation attempt
  now writes its own line to `audit.jsonl`, carrying a new `denied_by` field:
  `"readonly"` when the write gate refused it, `"scope"` when per-client
  module scoping did. `denied_by` is `null` on every call that was actually
  dispatched, so `jq 'select(.denied_by)' audit.jsonl` answers "what did my
  agent try to do that it was not allowed to do" in one pass.

  It is a separate field rather than a convention on the error message
  because `success: false` already means three different things in this log —
  the tool raised, the controller returned an error, or the call was never
  made — and only the third is a security event. The record carries the
  timestamp, tool name, attempted arguments, and the authenticated
  `client_id` where the transport has one.

  Refusals are emitted above the `@audited` decorator (the gate turns the
  call away before it reaches a tool body), but they go through the same
  `AuditLog.emit` path, so attempted arguments are scrubbed exactly like a
  dispatched call's: a refused `create_wlan` does not write the caller's
  passphrase to disk. An audit-sink failure is logged and swallowed rather
  than surfaced, so it can never turn a clean refusal into a transport error.

### Changed

- `mcp-unifi-replay` now skips events with `denied_by` set instead of
  re-issuing them. Those calls were refused and never dispatched; replaying
  one against a live controller would perform the action the operator's own
  policy denied. They are reported as skipped, alongside the existing
  off-target-controller skip.
- `register_modules` now raises `UnclassifiedToolError` when a registered tool
  has no `mutates` declaration, when a tool exposes no tags set, or when the
  tool list cannot be enumerated at all. Tagging used to be best-effort;
  per-client scoping and read-only mode both depend on those tags, so a
  silent no-op is no longer an acceptable outcome.

### Fixed

- **`restore_config`'s stripped-secrets warning named only WLANs.** 0.20.0
  extended the force-disable to networks, so a restored site-to-site VPN comes
  back `enabled=false` because its pre-shared key is not in the envelope. The
  runtime warning still read "WLAN passphrases were stripped … restored WLANs
  will be force-disabled", so the operator most affected by the change — the
  one restoring a tunnel — was told only about WiFi. The warning now names
  both resource types and says why. The behavior was already correct; only the
  explanation was wrong, which is the harder kind of wrong to notice.

## [0.20.0] - 2026-08-12

### Fixed

- **SECURITY: read paths returned VPN and credential secrets in cleartext.**
  `mcp_unifi.redaction` has always described itself as the single source of
  truth for "every path that emits data", and its docstring told the story of
  the read path being fixed. Only two modules ever called it: `wlans` and
  `dynamic_dns`. Everything else handed the controller's records back
  untouched, so `list_networks` and `get_network_details` returned WireGuard
  `x_private_key` and `x_preshared_key`, site-to-site `x_ipsec_pre_shared_key`,
  and RADIUS `x_secret` straight into the caller's transcript. `backup_config`
  did the same inside its envelope, and UniFi Access `list_credentials` /
  `get_credential` returned enrolment material the same way.

  Two defects, one visible and one not:

  - **Pattern gap.** `SENSITIVE_KEY_PATTERNS` matches by substring, so `psk`
    catches `wpa_psk` and matches nothing in `x_ipsec_pre_shared_key` or
    `x_preshared_key` — neither string contains those three letters. Added
    `pre_shared_key` and `preshared_key` explicitly. A bare `radius` pattern
    was considered and rejected: it would redact `radiusprofile_id` and profile
    names, which are references, not secrets, and the tools that resolve them
    would break. `x_private_key` was already covered by `private_key`.
  - **Wiring gap.** Nothing intercepts a tool response, so `redact` only runs
    where a module calls it. Now wired into `list_networks`,
    `get_network_details`, `get_teleport_config`, `get_guest_portal`,
    `list_credentials`, and `get_credential`. Teleport and the guest portal
    were already safe by projection — a fixed key allowlist — which is a
    guarantee that lasts until someone adds a field; their tests monkeypatch
    the projection to a passthrough to prove the redaction now holds without it.

  `backup_config` gets the same treatment through its own sentinel. Its secret
  pass tested for the literal key `x_passphrase`, which covered WLANs and left
  network records alone; it now matches on `is_sensitive`, the same predicate
  the log and audit paths use, and runs over networks as well as WLANs.
  `restore_config` follows: any restored WLAN **or network** still carrying the
  `<redacted-on-backup>` sentinel in any field is forced to `enabled=false`, so
  a VPN tunnel is never stood up on a pre-shared key that is a published
  constant — the same protection WLANs already had against broadcasting a
  sentinel-passphrase SSID.

  Modules swept and deliberately left alone, because their records carry no
  field matching the pattern list: clients, DHCP, firewall rules and groups,
  routing, traffic rules and routes, port forwards, port profiles, content
  filtering, threat management, observability, honeypots, drift, IPv6,
  console, and Protect. IPv6, honeypot, threat-management, and console reads
  are additionally projections over a fixed key list.

  Reported by Adrian Birzu (@adibirzu), who identified the pattern gap and four
  of the unwired read tools in a fork review.

- **SECURITY: `create_iot_network` and `create_guest_network` echoed the
  passphrase back three ways.** Both take a `passphrase` and build a WLAN
  payload around it, and `wlans` had redacted the equivalent paths since the
  fix above while the composites had not. The `dry_run` preview returned the
  payload verbatim, the success response returned the WLAN record the
  controller echoes back with the PSK stored in it, and the rollback response
  returned that same record under `partial`. The rollback case is the worst of
  the three: it fires when something has already gone wrong, which is when the
  output gets pasted into an issue or a chat. All three now redact.

  The stub backend rewrites `x_passphrase` to the sentinel inside
  `create_wlan`, which is why a stub-mode test could not tell redaction from
  stub behaviour and the created-record regressions are driven in real mode
  against a controller mock that echoes the payload back the way a real one
  does.

- **SECURITY: device records carry credentials that matched no pattern at
  all.** `x_authkey` (device management/inform key) and `x_vwirekey` (wireless
  mesh uplink key) are secrets, and `psk`, `secret`, `token`, `private_key`
  and every other entry in the list missed both. That is why the sweep above
  cleared the devices module: the check was "does any field here match a
  pattern", and the honest answer was no.

  This is the more dangerous half of the defect, because the repair looks
  identical to a real one. Wrapping `list_devices` in `redact` without first
  adding the patterns would have produced a clean diff, a passing test suite,
  and exactly the same cleartext output. Both halves landed together, and the
  regression tests are verified to fail with either half reverted on its own.

  Patterns added: `authkey`, `vwirekey`, and `passwd` (which `password` does
  not catch, and which covers the stored `x_ssh_sha512passwd` hash). Wired
  into every path that emits a device record or something built from one:
  `list_devices`, `get_device_radios`, `set_port_state` (the real backend
  returns the device record the `PUT` echoed back, not just the port), the
  `before`/`after` `radio_table` entries the three `set_radio_*` tools show,
  and the `get_gateway_stats` / `get_device_stats` views. The stats views and
  `get_device_radios` are projections over a fixed key list; as with Teleport,
  their tests monkeypatch the projection to a passthrough so the redaction has
  to stand on its own.

  Rejected pattern candidates, each against a real near-miss in this
  codebase, and each now pinned by a negative test: `key`/`_key` would redact
  `setting_key` (echoed by every `set_*` preview), the guest-portal
  `keys_added`/`keys_lost` diff, and the WireGuard `public_key` that callers
  need to configure a peer; `auth` would redact the guest-portal `auth` mode
  and `auth_required`, hence `authkey`; `pin` would redact `pin_length` and
  substring-matches straight through `mapping`; `code` would redact
  `status_code` and `country_code`.

- **SECURITY: UniFi Access visitor passes and the third credential reader.**
  Found by re-sweeping specifically for the failure mode above — fields that
  are secrets but match no pattern, where redaction is a no-op wherever it is
  applied.

  `list_visitors` and `get_visitor` returned `pass_code`, the code that opens
  the door, in cleartext; it matched no pattern *and* neither tool called
  `redact`, while the docstring advertised the field as part of the return
  shape. Both spellings (`pass_code`, `passcode`) are now patterns and both
  tools redact. This changes a documented return shape, and it is safe to:
  the record's identifier is `id`, not `pass_code`, so `get_visitor` and every
  other lookup still work, and the host link, status, and validity window all
  still come back.

  `audit_expiring_credentials` reads `list_credentials` off the backend rather
  than calling the tool, so it never inherited that tool's redaction and
  handed back raw credential records — a module counting as covered because
  its two obvious readers were wired. It now redacts too.

  Left alone, and flagged rather than changed: `card_id` on an NFC credential.
  A reader does authenticate on it, but it is the identifier of a physical
  card, and `mcp_unifi.redaction`'s own rule is to add a pattern only when it
  names a value and never when it names a reference. If it should be treated
  as a secret, it sits inside an already-redacting path and needs only the
  pattern.

- **SECURITY: `X-API-Key` was never matched, and the docstring said it was.**
  Third finding from the same sweep, run mechanically this time: enumerate
  every literal dict key in `src/` and ask which credential-shaped ones
  `is_sensitive` misses. `api_key` does not contain `api-key`, so the header
  spelling fell straight through — while `mcp_unifi.redaction`'s own docstring
  opened by claiming "This catches `api_key`, `X-API-Key`, `unifi_api_key`".

  Not a live disclosure: request headers are built inside the httpx clients
  and are never emitted through a tool response. It matters anyway, because
  the structured logger and the audit log run the same predicate, so a header
  dict reaching either through an exception or an `extra={}` would have gone
  out intact — and a pattern list whose own docstring overstates it is exactly
  the defect this pass exists to close. `api-key` added; `X-CSRF-Token` was
  already covered by `token`.

  The rest of that sweep came back clean, and its results are what the
  rejected-pattern notes are drawn from: `key`, `setting_key`, `keys_added`,
  `keys_lost`, `auth`, `auth_required`, `auth_client_ids`, `pin_length`,
  `credential_id`/`credential_type`, `sso_enabled`, `privacy`, `license`,
  `signal`, and `assoc_time` are all references, labels, modes, or quotas —
  correctly unmatched.

### Changed

- **`SECURITY.md` and the security guide now state redaction coverage
  accurately.** Both described the redactor as a logging concern that also
  scrubbed WLAN passphrases from responses. They now name the shared pattern
  list, enumerate the read *and write* paths it covers, and say plainly that
  references such as `radiusprofile_id`, `setting_key`, and a WireGuard
  `public_key` are left intact on purpose.

- **`mcp_unifi.redaction`'s docstring now names both failure modes.** It
  described the wiring gap only. The quieter one is a `redact` call over a
  record whose secret field matches no pattern: a no-op that reads as
  coverage in a diff. The module now states that a redaction change is
  finished only when the read path calls `redact` **and** the pattern list
  actually matches the field, and that a test which would have passed with
  either half alone is not testing what it claims to. Each rejected pattern
  is recorded next to the near-miss that rejected it.

## [0.19.1] - 2026-08-09

### Fixed

- **SECURITY (image): dropped pip from the runtime layer.** pip 26.2.1 ships
  msgpack 1.1.2 and setuptools 70.3.0 vendored under `pip/_vendor/`, and Trivy
  scans those as installed packages — surfacing GHSA-6v7p-g79w-8964 (msgpack
  OOB read on Unpacker reuse) and CVE-2025-47273 (setuptools PackageIndex path
  traversal) on the 0.19.0 image. Neither is reachable from the server, but
  they were present. Runtime never runs pip: wheels are pre-installed into
  `/app/site-packages` by the builder stage and the entrypoint is a bare
  `python -m mcp_unifi.server`. Uninstalling pip removes the vendor tree
  entirely and the image passes Trivy at HIGH/CRITICAL with zero findings.
  Bumping pip would not have fixed it: 26.2.1 is already the current release
  and still vendors those versions.

## [0.19.0] - 2026-08-08

Two independent changes that share a premise: the server should tell the
caller the truth, and should not charge them a fortune in tokens to hear it.

### Added

- **Read-back verification on writes.** `update_vlan`, `update_wlan`, and
  `update_port_forward` now re-read the record from the controller after
  writing and compare it against what was requested. UniFi accepts a write,
  answers `rc: ok`, and stores something else: fields get silently dropped,
  `purpose="guest"` lands as `"corporate"`, a multi-field patch half-applies.
  None of that is visible to a caller who trusts the `PUT` response, because
  that response is the controller echoing its own intent rather than a read of
  what it persisted. Only an independent `GET` can contradict it.

  Every requested field lands in exactly one bucket: `persisted_fields`,
  `unchanged_fields` (already correct before the write, a satisfied request
  rather than a failure), `dropped_fields`, `coerced_fields` (including a
  value that compares equal but changed type, such as `True` stored as `1`),
  and `unverifiable_fields`. Secrets are always unverifiable: `x_passphrase`
  reads back redacted, so no honest claim can be made about whether a PSK
  write landed, and absence of proof is reported as absence of proof.

  A response carrying `verified: false` with `mutation_applied: true` means
  the controller accepted the write and did not store it exactly. That is
  **not a rollback**. The record may be in a mixed state, and a blind retry
  will re-send fields that already applied.

  A failed read-back is not a failed write. The mutation has already happened
  by that point, so losing the controller afterwards reports the fields as
  unverifiable instead of raising.

- **The verified delta reaches the audit log.** The verification block rides
  inside the normal response envelope, so the existing `@audited` decorator
  records it with no extra wiring. `mcp-unifi-replay` therefore replays
  against what the controller actually stored rather than what the caller
  intended to store.

- **Adaptive responses.** Clients that negotiate MCP `2025-06-18` or later now
  receive a bounded plain-language summary in the text block and the complete
  payload in `structuredContent`. On a `list_clients` call the text block
  drops from roughly 1,800 characters to 71, with nothing lost: every field is
  still reachable through the structured channel. A failed verification is
  quoted into the summary, so a silently-broken write cannot be missed while
  skimming.

  Clients on an older revision, and clients whose revision cannot be read,
  receive exactly the payload they received before. An unknown client is
  treated as an old client, because guessing high would truncate data for a
  client with nowhere else to read it while guessing low only costs tokens.

  Set `FORCE_FULL_TEXT_RESPONSES=true` to opt out entirely. That is the escape
  hatch for a client that advertises support it does not actually implement.

### Fixed

- **`set_guest_portal` could silently revert another admin's edit.** The
  confirm step wrote back the record as it read when the *preview* was
  generated, and preview tokens live five minutes. Because this is the only
  confirmable action performing a full-object read-modify-write, anything
  changed in that window was overwritten with the stale value and reported as
  an unrelated success. The record is now re-read inside the confirm step and
  the returned diff is computed against that fresh pre-write state, so it
  describes the write that actually happened.

- **`get_console_info` reported HTTP failures as a record of nulls.**
  `ProbeResult.reachable` means "the host answered", which any status
  satisfies, 401 and 500 included. The body of an error response is still a
  dict, so every field lookup returned `None` and the tool emitted a
  well-formed record in which everything was null. That is the same
  benign-looking-failure shape 0.18.0 was written to remove;
  `get_console_health` in the same module already gated on 2xx and this tool
  did not. Both now share an `_is_ok` helper.

- **A failed `/api/apps` probe was passed off as the application inventory.**
  The error body was returned under `installed_apps` whenever it happened to
  be a dict. A failed probe now reports `installed_apps: null` alongside an
  explicit `installed_apps_error`, so "the probe failed" is distinguishable
  from "no apps are installed".

- Added test coverage for the console and guest-portal modules, which shipped
  in 0.18.0 with none.

- The synthetic `{"result": "string"}` output schema that FastMCP derives from
  the tools' `-> str` annotation is no longer advertised. It described every
  tool as returning "a string", which is not a useful contract, and it caused
  FastMCP to populate `structuredContent` with the payload double-encoded:
  the same bytes in the text block and again as a JSON string, costing roughly
  twice the tokens rather than saving any.

- `charts/mcp-unifi/Chart.yaml` had `appVersion: "0.17.0"` while every other
  version surface read 0.18.0. Chart version bumped to 0.2.2.

## [0.18.0] - 2026-08-08

Written during a live UniFi Network outage. The theme is a single defect
class with three faces: **this server reported failures as benign-looking
successes.** Cleartext where redaction was promised, `[]` where a 404
occurred, and an opaque upstream error where a diagnosis belonged.

### Added

- **`get_console_health`** — the tool this release exists for. Probes UniFi OS
  and the UniFi Network application as two independent layers and returns a
  plain-language verdict: `healthy`, `network_app_starting`,
  `network_app_down`, `credentials_invalid`, `console_unreachable`, or
  `unknown`. During the 2026-08-08 outage every one of the ~130 existing tools
  returned the same opaque failure, because all of them wrap
  `/proxy/network/api/s/<site>/*`, which *is* the Network application. One
  call now answers "is the box down, is the app down, or are my credentials
  wrong" — three very different problems that previously looked identical.
- **`get_console_info`** — console identity and connectivity (model, MAC,
  device state, internet/cloud reachability, installed apps) from the UniFi OS
  layer, so it keeps answering while Network is down.
- **`get_console_firmware`** — firmware/update state via a console session.
  Response shape is **UNVERIFIED**: the endpoint is confirmed present on
  UniFi OS 5.1.19 (401 rather than 404 without a session) but no console
  credentials were available to observe its body, so the raw payload is passed
  through rather than reshaped against a guessed schema.
- **UniFi OS session auth** — optional `UNIFI_OS_USERNAME` / `UNIFI_OS_PASSWORD`
  as a second credential path alongside `UNIFI_API_KEY`. The Network API key
  does **not** authenticate the UniFi OS layer (verified live: `/api/users/self`
  and `/api/notifications` answer 401 with a valid Network key). Absent
  credentials degrade to a clear "not configured" message, never a bare 401.
- `mcp_unifi.clients.unifi_os` — new client for the console layer, carrying the
  full probed endpoint map and the proxy short-circuit warning in its docstring.

### Fixed

- **SECURITY: `list_wlans` leaked every WLAN's `x_passphrase` in cleartext.**
  Redaction existed for the audit log and for stub mode, but the real-mode
  **read path** passed controller records straight through — while
  `update_wlan`'s docstring and the README both advertised passphrase
  scrubbing. The same leak affected `list_dynamic_dns` /
  `get_dynamic_dns_details` (provider `x_password`), whose docstring likewise
  claimed the password "comes back redacted". Redaction rules moved to a new
  `mcp_unifi.redaction` module shared by the audit, logging, and **output**
  paths, and are now applied to every WLAN and Dynamic DNS read and write
  response, including `dry_run` previews. Secrets are redacted on read with no
  opt-in flag to reveal them. Regression tests assert on rendered tool output.
- **`list_events` fabricated a plausible negative.** A shared client helper
  converted HTTP 404/400 into an empty list, so `list_events` answered "no
  events" when the truth was "this endpoint no longer exists on this
  firmware". An empty result is indistinguishable from a quiet network, and
  during the outage this was misread as "the dead app cannot report on
  itself". The helper now raises `UniFiUnsupportedError`; the tool surfaces an
  explicit error naming the limitation. A silently wrong tool is more
  dangerous than a loudly broken one.
- **`list_alarms` regressed on Network 10.5.67.** `GET /list/alarm` worked on
  10.4.57 and now answers 400 `api.err.InvalidObject`. Re-probed on a settled
  controller with `stat/sysinfo` 200 as the control; no working alarm route was
  found on this version, so the tool now returns an explicit
  "unsupported on this controller version" error.

### Notes

- **No disk-usage metric is available.** A Network app that reaches "Starting"
  and dies is most often out of disk, but 15+ candidate UniFi OS storage
  endpoints were probed and all returned 404 on this firmware. Reported
  honestly rather than fabricated; read storage from the console UI or SSH.
- **`/proxy/network/status` reads counter-intuitively.** A *healthy* controller
  returns a minimal `{"meta": {"rc": "ok", "uuid": ...}}` envelope with no
  readiness fields at all; `up`, `server_running`, `db_migrating` and
  `app_context_status` materialise **only while the app is unhealthy**. Treating
  a missing `up` key as `False` reports a healthy app as down — a bug caught in
  this release's own first implementation and corrected by correlating 10
  consecutive samples against a real `stat/sysinfo` call. The health verdict now
  corroborates the self-report with an actual authenticated Network API call
  rather than trusting the envelope alone.
- **An unauthenticated 401 from `/proxy/network/*` proves nothing.** The UniFi
  OS proxy short-circuits anonymous requests before they reach the Network
  backend. Reading that 401 as "the app answered" produced a false all-clear
  during the outage. Every health probe is authenticated for this reason; the
  trap is documented in code so it is not re-learned.

## [0.17.0] - 2026-08-06

Ships a new per-client tool-scoping feature and hardens its token parser
before that feature reaches a broadly-installed release.

**Scope of the hardening in this release.** The three "Hardening" items
below all tighten the parser for the *new* `client_id:token:module1|module2`
scope form introduced in this same release. **No v0.16.x install had this
code path**, so no prior tagged release was exposed to the edge cases
addressed here. The legacy `token` and `client:token` forms are unchanged.

### Added

- **Per-client tool scoping by module.** Tokens can now carry an explicit
  module allow-list via the `client_id:token:module1|module2` scope form, so
  a caller can be given `network` without also receiving `protect` and
  `access`. When no scope is specified the token continues to inherit
  whatever the server has enabled, so existing tokens keep working.

### Hardening (new feature, no prior tagged release exposed)

- **Reject empty explicit scopes and fail closed on unresolved identity.**
  A token of the form `client_id:token:` (trailing colon, empty module
  list) is now rejected at parse time rather than interpreted permissively.
  Callers whose identity cannot be resolved from the bearer token are
  denied instead of falling through to a default allow.
- **Reject unknown module scopes and reserved delimiters in tokens.** Scope
  tokens naming modules the server does not know about, and tokens
  containing the reserved `:` / `|` delimiters inside the secret itself,
  now fail the parse rather than being silently coerced to an empty
  allowlist.

### Fixed

- **Audit log durability: `fsync` each JSONL line.** The audit writer
  buffered lines and only flushed on close, so a crash between calls could
  lose the last few audit entries. The server's "every tool call is
  recorded" claim is now true across an unclean shutdown. This is a
  durability fix, not a security fix — no audit data was ever leaked;
  entries could be lost on an unclean exit.
- Release verify step (added in 0.16.1) now covers this release too — every
  version surface must match the tag before the build proceeds.

### Dependency hygiene

- **`cryptography` 48.0.1 → 50.0.0** clears GHSA-g6cj-pr64-35w5. Bumped as
  prudent hygiene; whether mcp-unifi actually reached the vulnerable code
  path was not established, since the CVE is gated on specific API-usage
  patterns.
- Dependency bumps across the python-minor-patch group.
- `actions/checkout` bumped from 6 to 7 in CI.
- CI now runs `ruff format` and drops the gitignored `SESSION-RESUME.md`
  from the allowlist.
- Dockerfile comments corrected to describe the actual Python version and
  reproducibility framing.

## [0.16.1] - 2026-08-03

Maintenance and dependency-security release. No tool behaviour changes: every
tool signature, envelope, and dry-run/confirm path is identical to 0.16.0.

### Security

- **Pinned `mcp==1.29.0` to clear three HIGH CVEs** (CVE-2026-52869,
  CVE-2026-52870, CVE-2026-59950). The transitive pin was reachable because
  `fastmcp==3.4.5` accepts `mcp<2.0,>=1.24.0` and the lockfile had resolved to an
  affected version. Pinned directly in `requirements.in` rather than waiting on a
  fastmcp release.
- Bumped `astro` to `^7.1.6` in `docs/site`, clearing 7 open Dependabot alerts,
  and bumped the docs `vite` transitive for CVE-2026-53571.

### Changed

- Dependency bumps across the python-minor-patch group and the `python` base
  image digest, via Dependabot.
- Regenerated `requirements.lock` and `requirements-dev.lock` to clear
  pre-existing pin drift (fastmcp, uvicorn, joserfc, python-multipart, ruff,
  mypy, hypothesis).

### Fixed

- **The documented Docker quick start could not start.** HTTP is the default
  transport and `auth_required` defaults to `True` with an empty `auth_tokens`,
  so `docker run -e STUB_MODE=true ghcr.io/pete-builds/mcp-unifi:latest` (the
  first command in the README, and the one on the docs homepage) raised
  `ValueError` and exited rather than serving. Broken since auth landed in
  0.9.0. Every install path in the README now mints and passes a bearer token,
  and shows the matching `--header "Authorization: Bearer ..."` for
  `claude mcp add`. The Helm example had the same defect, since the chart ships
  `auth.required: true` with `auth.tokens: ""`.
- **Release tags did not describe their own version.** The version files are
  bumped by `release.yml` *inside the runner* after checking out the pushed tag,
  and the bump is only committed to `main` after the build, so the tagged tree
  reported the previous version: `v0.16.0` contained
  `version = "0.15.4"` in `pyproject.toml`, `__init__.py`, and `manifest.json`.
  Installing from `@v0.16.0` therefore produced 0.15.4 metadata, and rebuilding
  the tag verbatim did not reproduce the released artifacts. Version files are
  now bumped in a commit *before* the tag is cut, so the tag names the exact
  source tree the artifacts were built from. The in-runner sed in `release.yml`
  is retained as a no-op safety net.
- **MCP Registry publishes landed one release behind**, the same root cause seen
  from the registry side. `publish-mcp.yml` takes its own checkout of the tag and
  read the stale `server.json`, so the registry sat on 0.15.4 while GHCR served
  0.16.0. It now derives the version from the tag name and waits for the image to
  land in GHCR first, so the `io.modelcontextprotocol.server.name` ownership
  label resolves instead of racing the build.
- **Audit replay silently lost the authenticated caller.** `AuditEvent.client_id`
  was written to the JSONL by `to_json`, but `parse_jsonl` never read it back, so
  every parsed or replayed event reported `client_id=None`. Logs predating the
  field still parse via the dataclass default, so the schema stays at `"1"`.
- Dropped an unused `# noqa: S310` in the healthcheck that `ruff 0.16.0` began
  flagging, unblocking CI on `main`.

## [0.16.0] - 2026-07-06

### Added

- **5xx retry with exponential backoff on idempotent reads.** The three service
  clients (`UniFiClient`, `ProtectClient`, `AccessClient`) now retry a `GET` that
  comes back `5xx` (e.g. the `503` a gateway returns under load or mid firmware
  upgrade) up to two extra times with exponential backoff (0.25s, 0.50s). The
  retry policy lives in one place (`mcp_unifi/clients/retry.py`) and is shared by
  every client HTTP helper. **Writes are never retried on a 5xx:** only `GET` is
  eligible, because the server drives changes through a dry-run/confirm/rollback
  model and a replayed `POST`/`PUT`/`DELETE` could double-apply. The existing
  single retry on a connection blip (`ConnectError`/`RemoteProtocolError`) is
  preserved unchanged.
- **`maxLength` bounds on free-text and secret tool parameters.** Reusable
  length-bounded `Annotated[str, Field(max_length=...)]` types
  (`mcp_unifi/modules/_params.py`) are applied to 30 free-text/secret params
  across the network tools (names 128, SSID 32, passphrases/passwords 128,
  hostnames/DNS 253, free text 256, YAML spec 200 000, backup JSON 5 000 000),
  publishing a `maxLength` constraint in each tool's input schema. This bounds
  what reaches the UniFi controller (an unbounded name would otherwise be
  forwarded verbatim). Identifier-style params (`*_id`, `mac`, `controller`) are
  intentionally left unbounded — they are structurally validated downstream.

## [0.15.4] - 2026-06-14

### Fixed

- **`set_lan_ipv6` `prefix_id` now actually carves a distinct /64 for a SECOND
  PD LAN.** v0.15.2 added an optional `prefix_id` (typed `str`) that wrote
  `ipv6_pd_prefixid` but ALSO flipped `ipv6_setting_preference` to `auto` on
  every PD enable. On UniFi Network 10.4.57 the controller's `auto` mode manages
  the sub-prefix carve itself and hands the primary slice (id 0) to ONE LAN (the
  Default/MGMT LAN), leaving a second auto PD LAN with an empty `ipv6_subnets` —
  so a pinned `prefix_id` was effectively ignored. Probed live 2026-06-14:
  Default = auto / id 0 -> `2606:380:2000:4ad::/64`; TRUSTED = auto / no id ->
  `ipv6_subnets=[]`.
- **The fix:** when `prefix_id` is supplied with `interface_type="pd"`, the tool
  now writes `ipv6_pd_prefixid=<id>` AND pins `ipv6_setting_preference="manual"`
  (it no longer flips to `auto` in this branch), because only manual mode honours
  an operator-pinned sub-prefix. Both keys are added to the patch, so the strict
  read-modify-write and the PD scaffold-fill preserve them. Verified live: TRUSTED
  (VLAN20) with `prefix_id=1` persisted both fields and carved its own distinct
  /64 from Empire's /56.

### Changed

- **`prefix_id` is now `int` (was `str`).** Default sentinel `-1` means "not
  supplied" (so `0`, a real distinct sub-prefix id, is preserved as a value).
  Omitting `prefix_id` keeps the legacy `auto` carve unchanged (back-compat for
  the primary MGMT/Default LAN). The tool manifest schema now exposes
  `prefix_id` as `type: integer`.

## [0.15.3] - 2026-06-14

### Fixed

- **`set_lan_ipv6` PD enable no longer 400s with `api.err.InvalidIpv6Addr` on a
  fresh LAN.** v0.15.2 fixed the WAN binding but only succeeded on the
  Default/MGMT LAN because that record already carried a leftover PD-window
  scaffold (`ipv6_pd_start=::2`, `ipv6_pd_stop=::7d1`) from a prior half-config,
  which the strict read-modify-write preserved. A genuinely fresh LAN (TRUSTED,
  IoT, GUEST — `ipv6_setting_preference=manual`, every `ipv6_*`/`dhcpdv6_*` key
  unset) has no such fields, so the merged record carried `ipv6_pd_start: null`
  and the controller rejected it (HTTP 400 `InvalidIpv6Addr`).
- **Comprehensive fix (full delta, not one field).** Computed live against the
  UCG-Fiber (UniFi Network 10.4.57) by diffing the WORKING Default LAN against a
  fresh blank LAN. When enabling `interface_type="pd"`, the tool now fills the
  COMPLETE PD scaffold a blank LAN lacks, copied verbatim from Default's working
  record:
  - `ipv6_pd_start` `::2`, `ipv6_pd_stop` `::7d1` (the PD window the controller
    demanded — the `null` culprit)
  - `dhcpdv6_start` `::2`, `dhcpdv6_stop` `::7d1`, `dhcpdv6_leasetime` `86400`
    (DHCPv6 lease window)
  - `ipv6_ra_priority` `high`, `ipv6_ra_preferred_lifetime` `14400` (RA lifetimes)
  - `ipv6_aliases` `[]`
  - `ipv6_setting_preference` flipped `manual` → `auto`: a manual LAN validates
    and persists but the controller will not auto-carve a sub-prefix for it, so
    it never gets a global /64. Default runs `auto`.
- **Scaffold is non-destructive.** Each default is applied ONLY when the live
  record lacks that key (absent/null) AND the caller did not set it explicitly,
  so an already-configured PD LAN (like Default) keeps its own window via strict
  read-modify-write. The WAN-binding auto-resolve, the optional `prefix_id`, and
  the `none`/`static` paths from v0.15.2/v0.15.1 are unchanged.
- **Live-verified on TRUSTED (VLAN20, the fresh-LAN proof):** the full
  fixed-code payload (`pd` + `wan` binding + complete scaffold +
  `ipv6_setting_preference=auto`) was applied to TRUSTED end-to-end; the
  controller returned HTTP 200 `rc:ok` and the networkconf now matches Default's
  working PD config exactly. TRUSTED IPv6 is left ENABLED. The gateway had not
  yet carved TRUSTED's runtime `/64` onto its VLAN20 interface at ship time; that
  carve requires a gateway provision cycle, which is out of scope for a
  TRUSTED-only IPv6 change (do not force-provision the shared gateway). Config is
  correct and accepted; runtime convergence is the gateway's to complete.
- New stub + real-mode regression tests assert a fresh LAN (no pre-existing
  ipv6 fields) emits a complete, non-null PD payload (`pd_start`/`stop`
  populated, `pd_interface=wan`, full lease/RA scaffold, `auto` preference), and
  that an already-configured PD LAN is not clobbered.

## [0.15.2] - 2026-06-14

### Fixed

- **`set_lan_ipv6` PD enable path no longer 400s with
  `api.err.PdRequiresAssignedDhcpv6Wan`.** Enabling prefix delegation on a LAN
  (`interface_type="pd"`) was rejected by the controller on every apply. Root
  cause, fixed and verified live against the UCG-Fiber (UniFi Network 10.4.57):
  - **Missing WAN-uplink binding.** A PD LAN networkconf must reference which
    DHCPv6 WAN's delegation it draws from via `ipv6_pd_interface` (the WAN's
    networkgroup, lowercased — `"wan"` on this gateway). The tool emitted only
    `ipv6_interface_type="pd"` and omitted the binding, so the controller
    rejected the merged record. Probed live: `ipv6_interface_type=pd` alone →
    HTTP 400 `PdRequiresAssignedDhcpv6Wan`; adding `ipv6_pd_interface="wan"` →
    HTTP 200 and the LAN receives a global /64.
  - The fix auto-resolves the binding from the WAN that actually has DHCPv6-PD
    enabled (`ipv6_wan_delegation_type=="pd"` + non-disabled `wan_type_v6`) and
    injects `ipv6_pd_interface` into the patch. When no WAN delegates a prefix,
    the tool returns a clear error pointing at `set_wan_ipv6` instead of letting
    the controller 400.
  - **New optional `prefix_id` param.** A hex sub-prefix id selecting which /64
    to carve from the delegated /56, sent as `ipv6_pd_prefixid` (only with
    `interface_type="pd"`). On UniFi Network 10.4.57 the controller auto-carves
    the sub-prefix and ignores this value; it is accepted for forward/
    cross-firmware compatibility.
  - Strict read-modify-write for all non-IPv6 keys and the `none`/`static`
    paths are unchanged. Added stub + real-mode regression tests pinning the
    WAN-binding payload, the `prefix_id` forwarding, and the no-delegation
    error.
  - **Live-verified:** the Default/MGMT LAN was enabled end-to-end through the
    fixed code path. The gateway carved `2606:380:2000:4ad::/64` from the
    delegated `2606:380:2000::/56` (gateway LAN address
    `2606:380:2000:4ad::1`) and a real client picked up the global address
    `2606:380:2000:4ad:a6bb:6dff:feac:287c`. Default IPv6 is left enabled.

## [0.15.1] - 2026-06-14

### Fixed

- **`set_wan_ipv6` enable path no longer 400s with `api.err.InvalidValue`.**
  Enabling DHCPv6-PD on the WAN (`connection_type="dhcpv6"` +
  `prefix_delegation="prefix-delegation"`) was rejected by the controller on
  every apply. Two root causes, both fixed and verified live against the
  UCG-Fiber (UniFi Network 10.4.57):
  - **Wrong delegation enum value.** The controller stores/accepts
    `ipv6_wan_delegation_type: "pd"`, not `"prefix-delegation"` (the literal
    `"prefix-delegation"` is rejected with `InvalidValue`). The tool now accepts
    the descriptive `"prefix-delegation"` alias (and the raw `"pd"`) and
    normalises it to the `"pd"` wire value before the PUT.
  - **Inconsistent PD-size pair.** The live WAN record carries
    `wan_dhcpv6_pd_size_auto: false` with no `wan_dhcpv6_pd_size` key. When
    enabling delegation the tool now always emits a self-consistent pair: an
    explicit `pd_size` pins `wan_dhcpv6_pd_size_auto=false` + that size;
    enabling delegation with no explicit size pins
    `wan_dhcpv6_pd_size_auto=true` so the controller auto-sizes.
  - The strict read-modify-write for all non-IPv6 keys, the disable path, and
    dual-WAN targeting are unchanged. Added stub + real-mode regression tests
    pinning the exact accepted payload.

## [0.15.0] - 2026-06-12

### Added

- **Network tool expansion: firewall groups, static routes, and v2 traffic
  policies (18 new Network tools).** All four endpoint families were verified
  live read-only against the UCG-Fiber (UniFi Network 10.4.57) before build;
  each returns an empty list on a fresh gateway. Reads return the records as-is;
  every mutating tool carries `dry_run=True`, and the deletes use the
  preview-then-confirm token flow (`confirm_destructive_action`). A new
  reusable client helper `_v2_request` wraps the `/proxy/network/v2/api/site/<site>/...`
  surface (bare-list responses, unlike the legacy `{meta, data}` envelope).
  - **Firewall groups** (`/rest/firewallgroup`, folded into the firewall
    module): `list_firewall_groups`, `get_firewall_group_details`,
    `create_firewall_group` (type one of `address-group` /
    `ipv6-address-group` / `port-group`), `update_firewall_group` (full-PUT
    read-modify-write; members replaced wholesale, `group_type` preserved),
    `delete_firewall_group` (preview-token).
  - **Static routes** (`/rest/routing`, new `routing` module):
    `list_routes`, `get_route_details`, `create_route` (CIDR destination +
    next-hop + administrative distance), `update_route`, `delete_route`
    (preview-token).
  - **Traffic rules** (v2 `/trafficrules`, new `traffic` module):
    `list_traffic_rules`, `get_traffic_rule_details`, `create_traffic_rule`,
    `update_traffic_rule` (read-modify-write), `toggle_traffic_rule`
    (enable/disable).
  - **Traffic routes** (v2 `/trafficroutes`, policy-based routing):
    `list_traffic_routes`, `get_traffic_route_details`, `update_traffic_route`
    (incl. `kill_switch_enabled`), `toggle_traffic_route`.
- Stub parity: seeded in-memory state for firewall groups, static routes,
  traffic rules, and traffic routes so the offline stub backend round-trips
  create/update/delete for each.
- **Network detail + DNS tools (10 new Network tools).** All endpoints were
  verified live read-only against the UCG-Fiber (UniFi Network 10.4.57) before
  build. Mutating tools carry `dry_run=True`; deletes use the
  preview-then-confirm token flow (`confirm_destructive_action`).
  - **Network detail** (`/rest/networkconf`, folded into the VLAN module):
    `get_network_details` — the deep, sectioned view that complements
    `list_networks`. Resolves a network by `network_id` or `name` and groups
    the record into `network` (identity), `dhcp` (all `dhcpd_*`/`dhcpdv6_*`),
    `ipv6` (LAN IPv6: `ipv6_interface_type`, `ipv6_ra_enabled`,
    `ipv6_client_address_assignment`, `ipv6_pd_start`/`ipv6_pd_stop`, RA
    tuning), `vpn`, and `raw` sections. (No `create_network`/`delete_network`
    added: `create_vlan`/`delete_vlan` already cover non-VLAN corporate LANs
    via the `purpose` parameter, so a generic pair would be redundant.)
  - **DNS content filtering** (v2 `/content-filtering`, new `content_filtering`
    module; the gateway's adblock/category-blocking profiles):
    `list_content_filters`, `get_content_filter_details`,
    `update_content_filter` (read-modify-write; list fields replaced
    wholesale), `delete_content_filter` (preview-token).
  - **Dynamic DNS** (`/rest/dynamicdns`, new `dynamic_dns` module):
    `list_dynamic_dns`, `get_dynamic_dns_details`, `create_dynamic_dns`
    (provider/host/login/password/interface; password redacted in previews and
    reads), `update_dynamic_dns`, `delete_dynamic_dns` (preview-token).
  - A static-DNS-records API (`/v2/.../dns-records`) returned 404 on this
    firmware, so no static-DNS-record tools were built (no live surface).
- Stub parity: seeded a sample content-filtering profile (so get/update/delete
  round-trip) and an empty Dynamic DNS collection (matching the live gateway;
  create/update/delete still round-trip).
- **Stats & insights read pack (6 new Network tools, all read-only).** Every
  endpoint was probed read-only against the live UCG-Fiber (UniFi Network
  10.4.57) before build; tools were shipped only where the firmware exposes a
  working surface. All six are in `READ_ONLY_TOOLS` (no `dry_run`). Backend
  shaping (`clients/stats_shape.py`) trims the noisy controller records to a
  compact, stable LLM-facing payload identical across the stub and real
  backends.
  - `get_system_info` (`/stat/sysinfo`) — controller version, build, hostname,
    uptime, device type, and update-availability flags.
  - `get_gateway_stats` (gateway `/stat/device` record) — CPU %, memory %,
    board/CPU/PMIC temperatures, throughput counters, client count, WAN IP.
  - `get_device_stats(mac)` (`/stat/device`) — per-device uptime, CPU/mem,
    satisfaction, client count, throughput, and (for APs) tx-retries/packets.
  - `get_client_stats(mac)` (`/stat/sta`) — per-client signal/RSSI/satisfaction,
    uptime, tx/rx bytes and rates, retries, anomalies; wired fields when wired.
  - `get_client_sessions(mac="", hours=24, limit=50)` (`POST /stat/session`) —
    recent connection sessions, newest first, with assoc time, duration,
    throughput, and roaming detail; optional per-client filter.
  - `get_anomalies` (`/stat/anomalies`) — client-impacting anomalies
    (e.g. `USER_HIGH_TCP_LATENCY`) with the affected MAC and occurrence times.
  - **Deferred (no live surface on this firmware, not shipped):** IPS/IDS
    threat events (`/stat/ips/event`, `/stat/ips/events`, `/rest/ips`,
    `/stat/threat` all 404/400) and the full DPI pack (`get_dpi_stats`,
    `get_site_dpi_traffic`, `list_dpi_applications`, `list_dpi_categories`) —
    DPI is unpopulated on this gateway and the app/category reference dicts
    (`/stat/dpiapp`, `/stat/dpigroup`) 404. **Skipped as duplicates:**
    `get_top_clients` (the existing `list_top_talkers` already wraps the DPI
    by-station view) and `get_network_health` (the existing `get_site_health`
    already passes the full `/stat/health` per-subsystem record through).
- Stub parity: seeded sysinfo, anomalies, and client-session state plus
  `system-stats`/`temperatures`/`stat.ap` fields on the seed gateway and AP so
  the offline stub backend returns plausible stats for every Wave C tool.

## [0.14.0] - 2026-06-12

### Added

- **IPv6 / dual-stack configuration tools (3 new Network tools).** IPv6 is
  modelled entirely inside the `/rest/networkconf` records the VLAN tools
  already read-modify-write, so these tools reuse `list_networks` /
  `update_network` (`PUT /rest/networkconf/<id>`) — no new endpoint. Every
  write reads the live record first, mutates only the supplied IPv6 keys, and
  writes the rest back unchanged. Mutating tools carry `dry_run=True` with a
  `before`/`after` diff.
  - `get_wan_ipv6` — read-only view of the WAN uplink IPv6 config:
    `wan_type_v6` (connection type), `ipv6_wan_delegation_type`,
    `wan_dhcpv6_pd_size_auto`/`wan_dhcpv6_pd_size`, `wan_ipv6_dns_preference`,
    `ipv6_setting_preference`. The read-before-write companion for
    `set_wan_ipv6`.
  - `set_wan_ipv6` — set the WAN IPv6 connection type
    (`disabled`/`dhcpv6`/`pppoe`/`static`), prefix delegation
    (`none`/`prefix-delegation`), PD size (48-64), and IPv6 DNS preference.
    Multi-WAN gateways select by `wan_name`. The `dry_run` output includes an
    explicit **blast-radius** note: changing the WAN IPv6 type re-establishes
    the WAN IPv6 session (IPv6 hosts briefly lose reachability; IPv4 is
    unaffected).
  - `set_lan_ipv6` — set a LAN/VLAN's IPv6 interface type
    (`none`/`pd`/`static`), Router Advertisements on/off, address-assignment
    mode (`slaac`/`dhcpv6`), and DHCPv6 DNS (auto or up to four explicit
    servers). Refuses a WAN target and points the caller at `set_wan_ipv6`.
- `list_networks` now surfaces each network's IPv6 state inline
  (`ipv6_interface_type`, `ipv6_ra_enabled`, `ipv6_client_address_assignment`)
  so callers see dual-stack status without a separate read.
- Stub parity: the seeded stub state now carries a WAN `networkconf` record
  and IPv6 keys on the LAN so the IPv6 tools return plausible state offline.

### Field surface (probed live, 2026-06-12)

- Probed a UCG-Fiber on UniFi Network 10.4.57 (Empire Access uplink, ASN
  40545). All WAN and LAN IPv6 keys above are present and writable on the
  `networkconf` records.

### Not added

- An IPv6-specific firewall tool. On this firmware the `/rest/firewallrule`
  records carry **no** IP-family/version field and only the `LAN_IN` ruleset
  is present, so IPv4 and IPv6 rules cannot be distinguished through this API
  surface. Follow-up gap: when IPv6 is enabled, IPv6 inbound hosts are not
  separately firewalled by the existing rule tools. Track separately before
  exposing global IPv6 to LAN clients.

## [0.13.0] - 2026-06-11

### Added

- **AP radio tuning and device management tools (5 new Network tools).**
  All write tools read the live device record first, mutate only the
  targeted radio's `radio_table` entry, and PUT the full table back
  (`PUT /rest/device/<id>`, the same endpoint `set_port_state` already
  uses) — untargeted radios and fields are preserved byte-for-byte.
  Every response includes the `before`/`after` values for the changed
  radio, and `dry_run=True` previews the exact diff without writing.
  - `get_device_radios` — read-only per-radio view: channel, width,
    `tx_power_mode`, `tx_power`, min-RSSI state, and the hardware
    `min_txpower`/`max_txpower` bounds. The read-before-write companion
    for the tools below.
  - `set_radio_tx_power` — per-radio transmit power mode
    (`auto`/`high`/`medium`/`low`/`custom` + exact dBm for custom,
    validated against the radio's supported range).
  - `set_radio_min_rssi` — enable/disable minimum RSSI per radio with a
    threshold in dBm, for kicking sticky clients toward a closer AP.
  - `set_radio_channel` — per-radio channel (`auto` or fixed) and/or
    channel width (20/40/80/160/240/320 MHz).
  - `rename_device` — set a device's display name.
  - Bands are addressed as `2g`/`5g`/`6g` (raw UniFi ids `ng`/`na`/`6e`
    also accepted).
- Backend seam: `get_device_by_mac` + `update_device` on the `Backend`
  protocol, both stub and real implementations.

### Not added

- A band-steering toggle was considered and dropped: probing a live
  UCG-Fiber (UniFi Network 10.4.57, AP fw 6.7.41) found no
  `bandsteering_mode` on device records and no per-WLAN steering toggle —
  recent firmware handles band assignment automatically.

## [0.12.0] - 2026-06-03

### Fixed

- **`list_alarms` uses the real alarm route on current firmware:**
  `GET /api/s/<site>/list/alarm?archived=<bool>` (the v0.11.0
  `POST /stat/alarm` form still 404'd against a live UCG-Fiber on
  UniFi Network 10.4.57), plus a defensive client-side `archived` filter.
- **`list_events` degrades gracefully on firmware with no event route:**
  `/stat/event` is genuinely absent on UCG-Fiber / Network 10.4.57 (404),
  so the client returns `[]` instead of erroring, and passes records
  through unchanged if a future firmware restores the route.
- `/health` echoes the running version in its JSON body.

## [0.11.0] - 2026-06-03

### Fixed

- **`list_alarms` and `list_events` no longer 404 on UniFi OS gateways.**
  On UniFi Network 9.x (UCG-Fiber, UDM) the legacy
  `GET /stat/event?_limit=...` and `GET /stat/alarm?archived=...&_limit=...`
  forms return HTTP 404 (`api.err.NotFound`). Both calls now `POST` to the
  same path with a JSON body `{"_limit", "_sort": "-time"}` (the modern
  controller contract, matching the existing `get_speedtest_results`
  migration). `list_alarms` over-fetches and filters the `archived` flag
  client-side, since server-side `archived` body filtering is inconsistent
  across firmware revisions. Alarm records surface the originating client
  MAC (`user`/`sta`), AP MAC (`ap`), `ssid`, `subsystem`, `msg`, and
  `time`/`datetime` fields unchanged.

### Changed

- **`/health` now returns a JSON `{"status": "ok", "version": ...}` body**
  instead of a bare `ok` string, so deploy checks can read the running
  version in one line (`curl .../health | jq .version`). The version is
  resolved from the installed package metadata
  (`importlib.metadata.version`), falling back to the in-tree
  `__version__` for source/editable runs. The Docker `HEALTHCHECK` gates
  on the HTTP 200 status code, not the body, so this change does not
  affect container health reporting.

## [0.10.1] - 2026-05-28

> **Fix-only release.** Routes controller-resolution errors through the
> standard ``err()`` envelope so they no longer escape as raw framework
> errors. No new tools.

### Fixed

- **Controller-resolution errors now return the ``err()`` envelope.**
  The dispatcher-layer resolution errors (``AccessNotAvailableError``,
  ``ProtectNotAvailableError``, ``UnknownControllerError``) are siblings
  of ``UniFiError``, not subclasses, so they slipped past each tool's
  ``except UniFiError`` guard and surfaced as raw framework errors. Most
  visible on the new Access module: enabling ``access`` without
  ``access_*`` config in real mode registered the tools but left the
  registry with no Access backend, so the first call raised an
  unhandled ``AccessNotAvailableError``.
- Added ``resolve_backend(registry, controller, kind)``, which
  translates the three resolution errors to ``UniFiError`` at the single
  seam every tool already guards. Migrated all Access, Network, and
  Protect tools to it; ``backup.py`` and ``drift.py`` now catch
  ``UniFiError`` instead of the raw resolution ``KeyError``.

### Changed

- An unknown / typo'd controller name on a Network or Protect tool now
  returns the ``err()`` envelope instead of raising. The
  no-silent-fallback guarantee is unchanged; ``test_multi_site`` was
  updated to pin the new contract.

## [0.10.0] - 2026-05-27

> **UniFi Access module: 18 read-only tools for doors, credentials,
> visitor passes, badge-scan events, and hub / reader hardware.**
> Brings the project to 86 total tools (57 Network + 11 Protect + 18
> Access). Access is opt-in, like Protect: set
> ``MCP_UNIFI_MODULES_ENABLED=network,protect,access`` to load all three.

### Added

- **UniFi Access module (opt-in).** New ``access`` module name for
  ``MCP_UNIFI_MODULES_ENABLED``. Ships 18 read-only tools across six
  surface areas:
  - Doors: ``list_doors``, ``get_door``, ``list_door_groups``
  - Policies: ``list_access_policies``, ``get_access_policy``
  - Credentials: ``list_credentials``, ``get_credential``,
    ``audit_expiring_credentials`` (composite read, surfaces
    credentials expiring in the next N days with computed
    ``days_until_expiry``).
  - Visitors: ``list_visitors``, ``get_visitor``
  - Events: ``list_access_events``, ``get_recent_access_events``,
    ``summarize_access_activity`` (composite, rolls up grants / denies
    by door and user), ``list_failed_access_attempts``
  - Devices: ``list_access_devices``, ``get_access_device``
  - System: ``get_access_system_info``, ``list_access_users``
- **New env vars** ``UNIFI_ACCESS_HOST``, ``UNIFI_ACCESS_API_KEY``,
  ``UNIFI_ACCESS_PORT`` (default ``12445``). The Access API key is
  **separate** from the Network key. Per-controller equivalents
  (``access_host``, ``access_api_key``, ``access_port``) are available
  in the YAML controllers file.
- **Stub mode coverage.** A fresh ``AccessStubState`` seeds 2 doors,
  1 door group, 1 access policy, 3 credentials (NFC / PIN / mobile),
  1 active visitor pass, 50 synthetic events spread across the last
  24 hours, 3 users, 1 hub, and 2 readers. Cross-references between
  users, credentials, doors, and devices are wired so the
  ``list_access_users`` ``credential_ids`` field actually points at
  real credentials.
- **Docs.** New ``reference/access`` page (full tool reference) and
  new ``guides/access-setup`` (dual-auth nuance, env-var wiring,
  common audit patterns).

### Changed

- **README hero.** Now reads ``Network + Protect + Access`` and the
  tool-count summary updated to ``57 + 11 + 18`` (86 total). Test
  count bumped from 537 → 619.

### Notes

- **Read-only by design.** UniFi Access mutations (door unlock,
  credential issuance, visitor pass create, policy update, device
  reboot) require a local username / password session, not the API
  key. v0.10 sticks with Option A (API-key reads only) so the
  v0.9.x API-key-first security posture stays intact. Write tools are
  deferred to a future v0.11+ gated by a separate explicit decision
  to introduce session-token auth alongside the API key.
- **Stub-mode-only development substrate.** Pete has no UniFi Access
  hardware. ``AccessClient`` is exercised end-to-end via
  ``respx``-mocked HTTP tests in ``tests/access/test_real_mode.py``.
  Hardware-validated real-mode integration lands in v0.10.x via a
  community tester or a future hardware acquisition.

## [0.9.1] - 2026-05-27

### Fixed

- **Auth env vars now work as documented.** v0.9.0 documented
  ``MCP_UNIFI_AUTH_TOKENS`` and ``MCP_UNIFI_AUTH_REQUIRED`` everywhere
  (README, guide, .env.example, Helm chart, error messages) but the
  underlying pydantic-settings fields had no prefix alias, so only the
  bare ``AUTH_TOKENS`` / ``AUTH_REQUIRED`` names worked. Added
  ``validation_alias`` to both fields. Both naming schemes now resolve
  to the same field; new deployments should use the documented
  ``MCP_UNIFI_AUTH_TOKENS``.

## [0.9.0] - 2026-05-27

> **Bearer-token authentication on HTTP transport, secure by default.**
> Anyone running v0.8.0 over streamable-http MUST either configure
> ``MCP_UNIFI_AUTH_TOKENS`` or explicitly opt out with
> ``MCP_UNIFI_AUTH_REQUIRED=false`` before upgrading. Stdio is unaffected.

### Added

- **HTTP transport authentication.** Streamable-HTTP requests are now
  authenticated via the ``Authorization: Bearer <token>`` header. Tokens
  are configured via the ``MCP_UNIFI_AUTH_TOKENS`` env var as a CSV of
  either bare tokens (auto-assigned client_id ``client-0``,
  ``client-1``, ...) or ``name:token`` pairs (named clients show up in
  the audit log by name). Backed by FastMCP's ``StaticTokenVerifier``.
- **Per-call authenticated client_id in the audit log.** Every entry now
  carries a ``client_id`` field. Set to the authenticated client's id on
  HTTP transport, ``null`` on stdio or when auth is disabled. Old logs
  without the field continue to parse via the dataclass default — no
  schema bump.

### Changed

- **BREAKING (HTTP transport only).** ``build_server`` raises at startup
  if ``mcp_transport=streamable-http`` and ``auth_required=true`` (the
  default) and no tokens are configured. Migration: generate a token
  with ``openssl rand -hex 32``, set ``MCP_UNIFI_AUTH_TOKENS=<token>``,
  update each client config to send the ``Authorization`` header. Stdio
  transport is unaffected — the parent process owns the security
  boundary, so layering bearer auth there would be theatre.
- New env vars: ``MCP_UNIFI_AUTH_TOKENS`` (default empty),
  ``MCP_UNIFI_AUTH_REQUIRED`` (default ``true``). The latter is an
  escape hatch for single-host trusted-boundary deployments; flipping
  it logs a loud WARNING at boot.

### Internal

- ``Settings.auth_token_map`` parses the CSV into the dict shape FastMCP
  expects, rejecting duplicate tokens and empty values at config-load
  time rather than first-request time.
- ``@audited`` decorator pulls ``client_id`` from
  ``fastmcp.server.dependencies.get_access_token()`` per call. Falls
  back to ``None`` outside an HTTP request scope (stdio, direct
  ``server.call_tool`` invocations, tests).

## [0.8.0] - 2026-05-26

> **UCG-Fiber security/VPN coverage.** Seven new Network tools for
> Threat Management (IDS/IPS), Honeypot, and Teleport VPN, plus a fix
> for the long-standing sparse-record bug in ``get_speedtest_results``.

### Added

- **Threat Management (IDS/IPS).** Two tools that wrap the controller's
  ``ips`` setting record.
  - ``get_threat_management`` — current state: enabled flag, mode
    (``off`` / ``ids`` / ``ips``), active signature categories, enabled
    networks, plus adjacent feature flags (endpoint scanning, ad
    blocking, DNS filtering, honeypot).
  - ``set_threat_management(enabled, mode, signature_categories, ...)``
    — partial-update via ``POST /set/setting/ips``. ``enabled=False``
    forces ``mode=off``; supplying ``signature_categories`` replaces
    the active list wholesale.
- **Honeypot.** Three tools backed by the ``honeypot`` list inside the
  ``ips`` setting (honeypots are not a dedicated REST collection on
  UniFi Network 9.x).
  - ``list_honeypots`` — current entries + global enabled flag, with
    network-name lookup for friendly output.
  - ``create_honeypot(network_id, ip)`` — validates the IPv4, refuses
    duplicates, appends to the list, flips ``honeypot_enabled=true``.
  - ``delete_honeypot(id)`` — preview-then-confirm (matches the v0.7.0
    destructive contract); rewrites the list with the entry removed.
- **Teleport VPN.** Two tools that wrap the local controller's
  ``teleport`` setting. The client roster and invitation lifecycle
  are not exposed via the local Network API on UCG-Fiber fw
  5.1.12.33296 — Apoc should treat those operations as UI-only.
  - ``get_teleport_config`` — current state plus a list of underlying
    wireguard-server networks and a ``clients_via_local_api=false``
    indicator so callers don't ask for a roster here.
  - ``set_teleport_enabled(enabled)`` — toggle the listener.

### Fixed

- **``get_speedtest_results`` returned sparse records.** On UCG-Fiber
  fw 5.1.12.33296 the legacy ``GET
  /stat/report/archive.speedtest?_limit=...`` returns records that
  only carry ``_id`` / ``oid`` / ``o`` — the metric fields are not
  projected. The client now issues a ``POST`` with an ``attrs``
  projection list. The controller returns ``xput_upload`` rather than
  the older ``xput_up``; the client normalises both fields onto the
  result so existing callers see the documented shape regardless of
  the controller version.

### Internal

- New per-key setting access on the client + backend:
  ``UniFiClient.get_setting(key)`` and ``UniFiClient.set_setting(key,
  patch)`` wrap ``GET /rest/setting/<key>`` and ``POST
  /set/setting/<key>``. Stub state gains an in-memory ``settings``
  dict seeded with realistic ``ips`` and ``teleport`` records.

## [0.7.0] - 2026-05-25

> **Breaking: preview-then-confirm for destructive Network tools.** All six
> ``delete_*`` tools in the Network module now return a preview envelope
> with a single-use token instead of mutating the controller directly. A
> new ``confirm_destructive_action(token)`` tool runs the queued delete.
> Tokens expire 5 minutes after issuance. Existing flows that call
> ``delete_firewall_rule(rule_id="...")`` and expect immediate deletion
> MUST be updated to follow the preview with a confirm call. Migration
> below.

### Breaking changes

- **Six ``delete_*`` tools changed contract.** ``delete_firewall_rule``,
  ``delete_vlan``, ``delete_wlan``, ``delete_port_profile``,
  ``delete_port_forward``, and ``delete_static_dhcp_lease`` no longer
  delete on their own. They:
  1. Resolve the target via the existing list lookup.
  2. Generate a UUID4 token, store a :class:`PendingAction` in an
     in-process registry with a 5-minute TTL.
  3. Return a preview envelope:

     .. code-block:: json

        {
          "preview": true,
          "action": "delete_firewall_rule",
          "controller": "default",
          "resource": {"_id": "abc", "name": "..."},
          "token": "<uuid4>",
          "expires_at": "<iso8601>",
          "confirm_with": "confirm_destructive_action"
        }

  Callers commit the change by passing ``token`` back to
  ``confirm_destructive_action(token=...)``. ``dry_run=True`` still works
  and still returns the legacy ``{"dry_run": true, "would_delete": ...}``
  envelope (no token, no commit step possible) for informational use.

- **The "missing record" error envelope changed.** Pre-0.7.0 the six
  ``delete_*`` tools returned ``{"deleted": false, "<id>_id": "..."}``
  when the target didn't exist. Post-0.7.0 they return the standard error
  envelope ``{"error": "... not found", "stub_mode": bool}`` from the
  preview lookup. Callers branching on ``result["deleted"]`` need to
  branch on ``result.get("error")`` instead.

### Added

- **``confirm_destructive_action(token: str)`` tool.** Resolves a
  preview token, runs the queued executor, removes the token from the
  registry, returns the standard delete-tool result. Unknown, used, or
  expired tokens return the standard error envelope.
- **``src/mcp_unifi/modules/network/_pending.py``** holds the
  :class:`PendingAction` dataclass and :class:`PendingActionsRegistry`.
  Module-global, lazily swept on every access. ``reset_pending_actions``
  is the test-isolation seam.
- **``scripts/generate_tool_manifest.py``** introspects the FastMCP
  registration and emits one MDX file per tool under
  ``docs/site/src/content/docs/tools/``. Re-runs are deterministic. A
  pre-commit hook keeps the docs in sync with the registered surface.
- **``.pre-commit-config.yaml``** wires up the manifest generator, ruff
  (lint + format), and mypy strict. Run ``pre-commit install`` once per
  clone.

### Audit log

- Two events per destructive action now: the preview call (action name +
  resolved resource ID), and the confirm call
  (``confirm_destructive_action`` with the token). A future replay tool
  can stitch the two halves together via the shared token.

### Migration

Old flow:

.. code-block:: python

    delete_firewall_rule(rule_id="abc")

New flow (two calls):

.. code-block:: python

    preview = delete_firewall_rule(rule_id="abc")
    confirm_destructive_action(token=preview["token"])

For a single-step UX, agents (e.g. Apoc) should chain preview → confirm
inside their handler. ``dry_run=True`` is unchanged and still returns
the legacy preview shape with no token.

## [0.6.1] - 2026-05-25

> **Bugfix release for UniFi Network 9.x (Zone-Based Firewall).** Two
> issues blocked Stage 6 of the home segmentation rollout against a real
> UCG-Fiber controller on 9.x: ``create_firewall_rule`` was using the
> pre-9.x rule_index band and was missing the network-conf type
> discriminator. Both are now fixed. No tool renames, no breaking
> signature changes.

### Fixed

- **``create_firewall_rule`` now works on UniFi Network 9.x.** Two
  controller-side validations were tripping the v0.6.0 tool:
  1. ``api.err.FirewallRuleIndexOutOfRange`` for any ``rule_index`` in
     the legacy 2000-3999 band. UniFi 9.x ZBF reserves the low bands for
     controller-managed rules; user rules must sit at ``20000`` and
     above. The tool's default is now ``rule_index=20000``.
  2. ``api.err.FirewallRuleNetworkConfTypeRequired`` whenever a rule
     references a network conf by ``_id``. The controller now requires a
     paired discriminator field. The tool emits
     ``src_networkconf_type`` / ``dst_networkconf_type`` (default
     ``"NETv4"``) alongside ``src_networkconf_id`` / ``dst_networkconf_id``.
     Address-only rules (CIDR via ``src_address`` / ``dst_address``) are
     unchanged: the discriminator is omitted when no ``_id`` is set.
- **Composite tools (``create_iot_network``, ``create_guest_network``,
  ``provision_homelab_service``) also bumped to the 9.x rule_index
  band** (``20000`` / ``20400`` baselines), since they hit the same
  ``OutOfRange`` failure when applied against a 9.x controller.

### Added

- **``src_networkconf_type`` and ``dst_networkconf_type`` parameters on
  ``create_firewall_rule``.** Both default to ``"NETv4"`` and are only
  emitted when the matching ``*_networkconf_id`` is set.

### Changed

- **Docstring on ``create_firewall_rule``** rewritten. Replaces the
  outdated "2000-3999 range, 2500 is a safe default" claim with the
  9.x ZBF reality (≥20000 for user-defined LAN_IN rules) and documents
  the new discriminator fields. Other agents (Apoc) read this docstring
  to learn the tool; accuracy matters here.

### Tests

- New: ``test_create_firewall_rule_default_rule_index_is_zbf_range``
  pins the default to the ≥20000 band.
- New: ``test_create_firewall_rule_omits_type_without_networkconf_id``
  pins the "no discriminator on address-only rules" contract.
- Updated: ``test_create_firewall_rule_with_networkconf_ids`` now
  asserts that both discriminators ride along with the network IDs.

### Background

The bugs surfaced during Apoc's Stage 6 rollout (matrix of 9 LAN_IN
rules across MGMT/TRUSTED/IoT/GUEST VLANs) against Pete's UCG-Fiber on
UniFi Network 9.x. Handoff brief lives in
``Mine/Self-Hosted/execution/.apoc-to-forge-handoff.md``.

## [0.6.0] - 2026-05-23

> **Network segmentation tool-surface release.** Fixes the
> ``api.err.ApGroupMissing`` failure on real-mode ``create_wlan`` against
> UCG-Fiber and fills three audit-driven gaps that surfaced while planning
> the network-segmentation rollout (VLAN per device tier + per-SSID firewall
> matrix). Behavior of every other tool is unchanged.

### Added

- **``list_ap_groups`` tool.** Read-only. Wraps the v2 controller endpoint
  ``/v2/api/site/<site>/apgroups`` and returns every AP group with ``_id``,
  ``name``, ``attr_hidden_id``, ``device_macs``, ``site_id``. Used by
  ``create_wlan`` to auto-resolve the controller's default AP group.
- **``update_static_dhcp_lease`` tool.** Convert or update an existing
  client to a fixed-IP reservation. Use this instead of
  ``create_static_dhcp_lease`` when the MAC already has a user record on
  the controller (any client that has ever connected). The controller
  rejects POST ``/rest/user`` for known MACs with ``api.err.MacUsed``;
  this tool resolves the existing ``_id`` via ``find_user_by_mac`` and
  PUTs the update to ``/rest/user/{_id}``.
- **``ap_group_ids`` and ``ap_group_mode`` parameters on ``create_wlan``.**
  When ``ap_group_ids`` is empty, the tool calls ``list_ap_groups`` and
  defaults to the group whose ``attr_hidden_id == "default"`` (falling back
  to the first group). ``ap_group_mode`` defaults to ``"all"`` so the new
  SSID broadcasts on every AP in the resolved group(s).
- **``src_port`` and ``dst_port`` parameters on ``create_firewall_rule``.**
  Enables port-scoped LAN_IN rules required by the segmentation matrix
  (e.g. IoT → MGMT:32400 for Chromecast → Plex). Single port, CSV
  (``"80,443"``), or range (``"3000-3100"``). Requires
  ``protocol="tcp"`` or ``protocol="udp"``.

### Fixed

- **``create_wlan`` no longer fails with ``api.err.ApGroupMissing``** on
  UniFi OS controllers. The controller rejected ``POST /rest/wlanconf``
  when the payload omitted ``ap_group_ids``; the tool now resolves and
  includes the default group automatically. Composites
  (``create_iot_network``, ``create_guest_network``) inherit the fix.
- **``create_vlan`` accepts both subnet forms.** UniFi stores
  ``ip_subnet`` as the gateway IP with mask (e.g. ``"10.0.50.1/24"``).
  Callers who pass the network form (``"10.0.50.0/24"``) get auto-promoted
  to gateway form before the POST, eliminating a class of silent failure.
  /24 only; other masks pass through unchanged.

### Tests

- New tests for ``list_ap_groups`` (stub + real + 500 path).
- New tests for ``create_wlan`` auto-resolving and honouring explicit
  ``ap_group_ids`` (real mode confirms the actual POST body carries
  ``ap_group_ids`` and ``ap_group_mode``).
- New tests for ``create_firewall_rule`` with ``dst_port`` set and unset
  (port fields omitted from the payload when empty).
- New tests for ``create_vlan`` subnet normalization (network form +
  gateway form both work).
- Existing composite real-mode tests updated to mock the apgroups endpoint
  alongside the legacy WLAN/network POSTs.

### Migration

No env var or transport changes. No breaking changes to existing tool
signatures; ``ap_group_ids`` and ``ap_group_mode`` on ``create_wlan`` and
``src_port`` / ``dst_port`` on ``create_firewall_rule`` are additive with
safe defaults. Existing callers continue to work; the ``api.err.ApGroupMissing``
failure on real-mode ``create_wlan`` is silently fixed on the first call.

---

## [0.5.1] - 2026-05-15

### Fixed

- **Dedicated `/health` endpoint.** Added a Starlette custom route at
  `/health` that returns 200 OK with body `"ok"`. The Docker healthcheck
  now hits this endpoint instead of `/mcp`, eliminating the `406 Not
  Acceptable` log line emitted on every healthcheck interval (every 30s)
  by the streamable-http MCP transport. Behavior of `/mcp` is unchanged.

---

## [0.5.0] - 2026-05-15

> **Stable release.** Promotes rc.1 + rc.2 to final, adds Phase 3 (UniFi
> Protect module), Phase 4 (distribution builds), and Phase 5 (docs site).
> Behavior of existing Network tools unchanged; all v0.4.x env vars still
> work. New capabilities are additive and opt-in.

### Added — Phase 3 (UniFi Protect Module)

- **12 Protect tools.** Read-only: `list_cameras`, `get_camera`,
  `list_motion_events`, `list_smart_detections`, `get_snapshot`,
  `get_event_thumbnail`, `list_recordings`, `list_doorbell_messages`.
  Destructive with `dry_run` support: `set_camera_recording_mode`,
  `set_camera_privacy_mode`, `set_motion_sensitivity`. Composite with
  rollback: `provision_camera` (recording mode + retention + sensitivity +
  privacy, rolls back applied steps on any failure).
- **`ProtectClient`.** Async httpx client for `/proxy/protect/api`, same
  `X-API-Key` auth as the Network client. Snapshot/thumbnail endpoints
  return raw bytes (base64-encoded in the tool response).
- **`ProtectStubState`.** In-memory state machine with 2 seed cameras (1
  G4 Doorbell, 1 G4 Pro), 5 motion events, 2 person smart-detections, tiny
  valid JPEGs for snapshots.
- **Opt-in.** Set `MCP_UNIFI_MODULES_ENABLED=network,protect` to enable.
  Default stays `network` only — no surface change for existing users.

### Added — Phase 4 (Distribution Builds)

- **`.dxt` Desktop Extension** for one-click install in Claude Desktop.
  `manifest.json` declares stdio transport and config UI for host, API key,
  stub mode, and modules. Built and attached to GitHub releases.
- **Helm chart** at `charts/mcp-unifi/`. Deployment + Service + Secret +
  Ingress (off) + NetworkPolicy (off). Published to GitHub Pages at
  `https://pete-builds.github.io/mcp-unifi/` via `chart-releaser-action`.
- **Smithery deployment manifest** (`smithery.yaml`). Docker runtime, config
  schema for host + API key + modules.
- **Cosign keyless signing** of container images via OIDC. Verify with
  `cosign verify ghcr.io/pete-builds/mcp-unifi:0.5.0
  --certificate-identity-regexp '...' --certificate-oidc-issuer
  https://token.actions.githubusercontent.com`.
- **Syft CycloneDX SBOM** attached to GitHub releases as a downloadable
  artifact (in addition to the OCI-attached SBOM from
  `docker/build-push-action`).

### Added — Phase 5 (Docs Site)

- **Astro Starlight docs site** at `docs/site/`, deployed to
  `https://pete-builds.github.io/mcp-unifi/` on push to main and on
  version tags. 21 pages: getting started, 4 install paths, 4 guides
  (multi-site, dry-run/audit, security, migration), 4 recipes (Claude
  Desktop, Claude Code, Cursor, Cline), 3 reference pages.
- **README overhaul.** Positioning, badges (CI, coverage, cosign, MIT),
  4 prominent install paths, factual comparison vs alternatives,
  quickstart, config table, links.

### Tests

- **461 tests passing** (was 383 at end of rc.2, +78 across Phase 3).
- **91% overall coverage.** `modules/protect/__init__.py`: 100%.
  `clients/protect.py`: 100%. `clients/protect_stubs.py`: 98%.

---

## [0.5.0-rc.2] - 2026-05-14

> **Release candidate.** Phase 2 polish on top of rc.1: drift audit,
> backup/restore, and LLM-readable tool descriptions across all 46 tools.
> Behavior of existing tools unchanged; signatures unchanged. Schema diff vs
> rc.1 is description-text only, plus 3 net-new tools.

### Added — Phase 2 (Network Polish)

- **`audit_network_drift`.** Read-only tool that compares current controller
  state to a YAML spec and returns a structured diff: missing resources, extra
  resources, and field-level drift across networks, WLANs, and firewall rules.
  Matches resources by `name` (case-insensitive). Useful for "is my controller
  in the state I declared?" workflows. Implemented in
  `src/mcp_unifi/modules/network/drift.py`.
- **`backup_config`.** Read-only snapshot of controller state into a versioned
  JSON envelope (`schema=1`): networks, WLANs, firewall rules, port profiles,
  static DHCP leases, port forwards. Skips transient data (clients, devices,
  observability). WLAN passphrases are stripped to a sentinel and the envelope
  is flagged `secrets_stripped: true` so restore can warn the operator.
- **`restore_config`.** Destructive tool (honors `dry_run`) that computes an
  ordered action plan to reach backup state from current state and applies it
  with rollback on partial failure. Cross-controller restore proceeds with a
  warning. Restored WLANs from a secrets-stripped envelope are recreated with
  `enabled=False` so the operator must reset passphrases before they go on the
  air. Implemented in `src/mcp_unifi/modules/network/backup.py`.
- **Tool description rewrites.** All 46 tools now follow a consistent pattern:
  verb-first one-line purpose, `Side effects:` bullets, `dry_run` hint on
  destructive tools, `Rollback:` contract on composites, an `Example:` line
  with realistic args, and per-parameter docstrings on `controller` and
  `dry_run`. Drives better LLM tool selection and is a real differentiator
  vs the 8 competing UniFi MCP servers.

### Changed

- **`scripts/compare_schemas.py`** gained a `--allow-description-changes` flag
  so Phase 2 description rewrites can be verified without flagging every tool
  as a regression. Param shapes (type, default, required) are still strictly
  enforced.
- **FastMCP description ordering** discovered: descriptions are truncated at
  the first Sphinx-style `Args:` block. All `Example:` lines moved to before
  `Args:` so they reach the LLM. Worth knowing for any future MCP server work.

### Tests

- 383 tests passing (was 346 at end of rc.1, +37 across Phase 2).
- 90% coverage maintained.
- New: `tests/network/test_drift.py` (15 tests),
  `tests/network/test_backup_restore.py` (17 tests, includes a Hypothesis
  property test for backup-mutate-restore convergence at 30 examples),
  `tests/test_tool_descriptions.py` (5 sanity tests).

### Backlog (not blocking)

- Composite `UnknownControllerError` propagation: `backup_config` and
  `restore_config` wrap unknown-controller errors in a clean envelope, but the
  4 Phase 1 composites + `audit_open_ports` let the error propagate as a raw
  exception. Both paths fail loudly so it's safe; the inconsistency is filed
  for v0.5.x cleanup.

---

## [0.5.0-rc.1] - 2026-05-14

> **Release candidate.** v0.5.0 stable awaits real-mode validation against
> Pete's UCG-Fiber. Single-controller users running v0.4.x see no behavioral
> change in real mode; legacy `UNIFI_HOST` + `UNIFI_API_KEY` env vars still
> auto-promote to a one-controller config. Multi-site, dry-run, and audit
> logging are additive.

### Added — Phase 1 (Multi-site, Dry-run, Audit)

- **Multi-site config.** `MCPUnifiConfig.controllers: list[ControllerConfig]`
  with `name`, `host`, `api_key`, `port`, `site`, `verify_ssl`. Optional
  `MCP_UNIFI_CONTROLLERS_FILE` env var points at a YAML file for >1
  controller. Every tool now accepts an optional `controller: str = "default"`
  parameter that selects which controller the call routes to.
- **Backward compat.** Existing single-controller env vars (`UNIFI_HOST`,
  `UNIFI_API_KEY`, `UNIFI_PORT`, `UNIFI_SITE`, `UNIFI_VERIFY_SSL`) auto-promote
  to `controllers=[ControllerConfig(name="default", ...)]`. No config change
  required for v0.4.x users.
- **`SecretStr` on `api_key`.** Controller credentials are now wrapped in
  Pydantic's `SecretStr`. Accessor `api_key.get_secret_value()` is required
  to read the cleartext; `repr()` and structured logging never echo the raw
  key. Existing logs already redacted the key; this hardens the in-memory
  representation too.
- **Module dispatcher.** `MCP_UNIFI_MODULES_ENABLED` env (default `"network"`)
  controls which modules register tools at startup. Currently only `network`
  ships; `protect` is reserved for Phase 3.
- **Network module split.** The single 1000-line `server.py` was split into
  10 files under `src/mcp_unifi/modules/network/` (vlans, wlans, firewall,
  port_profiles, clients, devices, dhcp, port_forwards, observability,
  composites). 43 tools, no behavior change, no schema change.
- **`Backend` protocol.** `StubBackend` (in-memory) and `RealBackend` (HTTP
  via `UniFiClient`) now share one async surface. Tools call `backend.X()`
  instead of branching on `settings.stub_mode`.
- **Dry-run on 27 destructive tools.** `dry_run: bool = False` parameter
  returns the predicted change set (payloads, predicted IDs, summary) without
  writing. Composite dry-runs return the full graph with placeholder IDs
  (`<dry-run-network-id>`, etc.) so callers can preview the shape end-to-end.
- **Audit log substrate.** `src/mcp_unifi/audit.py` writes one JSONL record
  per tool call: timestamp (UTC), controller, tool, scrubbed args, result
  shape, success flag, latency_ms. Configurable sink: file (default,
  `audit.jsonl`), stdout, or syslog. Args containing `passphrase`,
  `api_key`, `x_passphrase`, `password`, `secret` are scrubbed before
  emission.
- **`@audited` decorator.** Wraps every tool registration; emit happens
  uniformly so individual tool bodies stay clean.
- **`mcp-unifi-replay` CLI.** Re-issues calls from a JSONL audit log.
  Useful for migrations (export from controller A, replay against
  controller B) and reproducing test scenarios.
- **Hypothesis property tests.** Five property tests verify rollback
  correctness on the four destructive composites (`create_iot_network`,
  `create_guest_network`, `provision_homelab_service`, `quarantine_client`).
  For each, Hypothesis injects a failure at any of the composite's
  sub-steps and asserts that post-failure stub state is byte-identical to
  the pre-call snapshot. Deterministic CI profile pinned via
  `settings.register_profile("ci", deadline=None, derandomize=True)`.
- **`StubState.fail_next(method_name, exception)`.** Test helper that
  queues an exception to be raised on the next call to a named method.
  FIFO; multiple queued failures supported. Used by the property tests
  above. Purely additive — does not alter behavior outside of consuming
  a queued failure when one is present.
- **Multi-site test fixtures.** `two_controller_settings`,
  `two_controller_states`, `multi_site_server` in
  `tests/network/conftest.py`. Opt-in via explicit fixture request; per-
  resource tests still use single-controller defaults.

### Changed

- **Test layout.** `tests/test_tools.py` (~3000 lines) split into
  `tests/network/` per source module. Test count and assertions
  unchanged from v0.4.1; this is a pure reorganisation that mirrors the
  module split.
- Test count: 224 → 346 (added: dry-run, audit, replay-CLI, multi-site,
  property-rollback). Coverage: 91% (gate is 80%).

### Notes for upgrading

- **Single-controller users**: no action required. Set nothing new; the
  legacy env vars continue to work and auto-promote into the
  `controllers=[default]` shape internally.
- **Multi-controller users**: write a YAML file (one entry per
  controller) and point `MCP_UNIFI_CONTROLLERS_FILE` at it.
- **Audit log**: defaults to `audit.jsonl` in CWD. Set `MCP_UNIFI_AUDIT_SINK`
  to `stdout` or `syslog` to redirect, or `MCP_UNIFI_AUDIT_PATH` to choose
  a different file location.
- **Real-mode behavior unchanged** for single-controller users.

## [0.4.1] - 2026-05-14

### Fixed

- `create_port_forward` and `create_port_profile` no longer mask the
  underlying `UniFiError` with `"Attempt to overwrite 'name' in
  LogRecord"`. The exception handlers passed `extra={"name": name}` to
  `logger.exception`, colliding with Python logging's reserved
  `LogRecord.name` attribute. Renamed to `forward_name` /
  `profile_name`, matching the prefixed pattern already used by the
  VLAN, WLAN, and firewall-rule create paths.

## [0.4.0] - 2026-05-10

### Added

- **stdio transport** alongside the existing Streamable HTTP transport.
  Selected via the new `MCP_TRANSPORT` env var (`stdio` |
  `streamable-http`, default `streamable-http` for back-compat with
  existing Docker deploys). Lets Claude Desktop / `uvx` users spawn the
  server per session without running a long-lived container.
- stdio install path documented as `uvx --from git+https://github.com/pete-builds/mcp-unifi mcp-unifi`. Installs straight from the repo; pin a release with `@v0.4.0`. Skips PyPI entirely. (Original plan was a PyPI package; dropped to avoid the one-time PyPI account / publisher registration.)
- Quick-start in the README leads with the stdio path for desktop
  users; Docker remains the recommendation for homelab / multi-client
  setups.
- Three config tests covering `MCP_TRANSPORT` (default, accepted
  values, invalid values), plus a `safe_repr` test for the new field.

### Changed

- Logging now writes to **stderr** instead of stdout. Required for
  stdio transport (stdout owns the JSON-RPC framing); harmless for
  the HTTP path. Docker and journald collect stderr by default.
- `docker-compose.yml` explicitly sets `MCP_TRANSPORT=streamable-http`
  so the compose path is independent of the package default.

### Notes for upgrading

- **Docker users**: no behavioral change. The image still binds to
  `:3714/mcp`. If you re-pull the `:latest` tag or pin to `0.4.0` and
  reuse your existing `.env`, everything continues to work.
- **PyPI / uvx users**: set `MCP_TRANSPORT=stdio` in your client's env
  block (see README). The package default is `streamable-http`, so
  forgetting the override would start an HTTP server you don't want.

## [0.3.0] - 2026-05-09

### Added — 26 new tools across four tiers

**Tier 1 — CRUD gap fills (4 tools):**

- `update_firewall_rule(rule_id, updates)`: patch fields on an existing rule.
- `create_port_profile`, `update_port_profile`, `delete_port_profile`:
  full CRUD over switch port profiles (PoE, native VLAN, tagged VLANs,
  forwarding mode).

**Tier 2 — high-frequency ops (12 tools):**

- `block_client(mac)`, `unblock_client(mac)`, `reconnect_client(mac)`:
  per-client commands via `/cmd/stamgr` (`block-sta`, `unblock-sta`,
  `kick-sta`).
- `set_port_state(device_mac, port_idx, enable?, poe_mode?, portconf_id?)`:
  PATCH a single switch port via the device's ``port_overrides`` array. Real
  mode reads the device first to preserve other port overrides.
- `restart_device(mac)`, `locate_device(mac, on?)`: device-level commands
  via `/cmd/devmgr` (restart, set-locate / unset-locate).
- `list_dhcp_leases`, `create_static_dhcp_lease`, `delete_static_dhcp_lease`:
  static DHCP reservations via the legacy `/rest/user` endpoint
  (`use_fixedip=true`).
- `list_port_forwards`, `create_port_forward`, `update_port_forward`,
  `delete_port_forward`: full CRUD over port-forward (DNAT) rules.

**Tier 3 — observability (7 tools):**

- `get_site_health`: per-subsystem status (wan, lan, wlan, www, vpn).
- `get_wan_status`: convenience wrapper that returns just the WAN record
  (link, ISP, public IP, throughput, latency).
- `list_events(limit?)`: recent controller events from `/stat/event`.
- `list_alarms(limit?, archived?)`: active or archived alarms from
  `/stat/alarm`.
- `trigger_speedtest`: kicks off a speed test via `/cmd/devmgr`.
- `get_speedtest_results(limit?)`: archived speed-test history.
- `list_top_talkers(limit?)`: DPI by-station report ranked by total bytes.

**Tier 4 — composites with rollback (4 tools):**

- `provision_homelab_service(name, mac, ip, network_id, ports?, wan_expose?)`:
  static lease + LAN_LOCAL accept rule + (optional) per-port forward rules
  in one call. Reverses every step on partial failure.
- `quarantine_client(mac, reason)`: block client + structured warning log
  carrying the reason for later forensics.
- `create_guest_network(name, ssid, passphrase, vlan_id, schedule?, ...)`:
  guest-purpose VLAN + guest SSID (client isolation) + LAN_IN drop rule,
  with rollback on partial failure (matches `create_iot_network` pattern).
- `audit_open_ports`: read-only review that lists active port forwards and
  WAN-facing ``accept`` rules (with the boilerplate established/related
  rule filtered out). No writes.

### Changed

- Stub seed grew a third device (a `USW24PoE` switch with a 24-port table)
  so port-state tools have a realistic target. `_seed_clients` now also
  carries ``tx_bytes``/``rx_bytes`` so `list_top_talkers` ranks
  meaningfully in stub mode.
- `StubState` gained an `audit_log` list capturing every block / unblock /
  reconnect / restart / locate / set_port_state action with timestamps.

### Tests

- Tool count: 15 → 41. Test count: 126 → 224. Coverage: 90% (well above
  the 80% gate).
- Tier 4 composites have full rollback coverage in stub mode (every
  failing step + the rollback-delete-failure path), plus real-mode HTTP
  rollback for `provision_homelab_service`.

## [0.2.0] - 2026-05-02

### Added

- `delete_wlan` MCP tool: removes a WiFi SSID by `_id`. Previously the
  underlying client method existed only to support `create_iot_network`'s
  rollback path.
- `update_wlan` MCP tool: patches an existing SSID. Accepts a partial dict
  of fields (name, hide_ssid, wpa_mode, x_passphrase, etc.); passphrases
  are redacted in the response.
- `delete_firewall_rule` MCP tool: removes a firewall rule by `_id`.
- `list_clients` MCP tool: returns connected wireless and wired clients
  with MAC, hostname, IP, signal/satisfaction (wireless), AP or switch
  port, and uptime/last_seen timestamps. Mirrors the controller's
  Insights → Clients view via the `/stat/sta` endpoint.
- Stub mode now seeds four realistic clients (two wireless with signal
  metrics, one wired NAS, one IoT device) so demos and tests have a
  meaningful surface to query.

Tool count goes from 11 to 15. Test suite grows from 101 to 126 tests at
unchanged 95% coverage.

### Changed

- Bumped runtime base image from `python:3.13-slim` to `python:3.14-slim`
  (digest-pinned). All dependencies provide Python 3.14 wheels.
- Bumped `uvicorn` 0.41.0 → 0.46.0 (websockets keepalive, contextvars
  isolation, `bytearray` body accumulation perf fixes).
- Bumped `python-dotenv` 1.1.0 → 1.2.2 (Python 3.14 support, symlink
  handling fixes; see breaking changes in their changelog if you call
  `set_key`/`unset_key` directly — this server does not).
- Bumped `docker/setup-qemu-action` 3 → 4 (Node 24 runtime).

### Security

- No CVEs fixed by this release; all dependency bumps are routine
  Dependabot updates with hash-pinned lockfile regeneration. Trivy fs and
  image scans remain at zero HIGH/CRITICAL findings.

## [0.1.0] - 2026-05-01

Initial public release.

### Added

- Eleven MCP tools for self-hosted UniFi gateway management:
  `list_devices`, `list_networks`, `create_vlan`, `update_vlan`, `delete_vlan`,
  `list_wlans`, `create_wlan`, `list_firewall_rules`, `create_firewall_rule`,
  `list_port_profiles`, and the composite `create_iot_network`.
- First-class **stub mode** with an in-memory state machine that mirrors a
  freshly-unboxed UCG-Fiber + U7 Pro deployment. Useful for development and
  for wiring up Claude Code flows before any hardware is on the network.
- **Real mode** that talks to a UCG-Fiber, UDM Pro, or other UniFi OS gateway
  via the local API key (`X-API-Key` header) over the legacy controller API
  at `/proxy/network/api/s/<site>/...`.
- **Rollback** for `create_iot_network`: if any step fails, all resources
  created earlier in the call are deleted (firewall rule → WLAN → VLAN). The
  response surfaces what was rolled back.
- **Hardened Docker image**:
  - Pinned base image by digest (`python:3.13-slim@sha256:...`)
  - Multi-stage build, slim runtime stage
  - Non-root user (UID 1000), no shell
  - Hash-locked Python deps installed with `--require-hashes`
  - `read_only` root filesystem in compose, `no-new-privileges`
  - Healthcheck via the `mcp_unifi.healthcheck` module
- **Structured JSON logging** with a defensive redactor that scrubs known
  sensitive keys (`api_key`, `passphrase`, etc.) from log records.
- **Pydantic Settings** for env-driven configuration with type/range
  validation at startup.
- **CI/CD**: GitHub Actions workflows for ruff lint, ruff format check, mypy
  strict, pytest with 80%+ coverage gate, Trivy fs and image scans, and a
  release workflow that publishes multi-arch (amd64/arm64) images to GHCR
  with SBOM, provenance, and a build attestation.
- **Dependabot** weekly updates for pip, Docker base image, and GitHub Actions.

### Acknowledgments

UniFi controller endpoint paths were cross-referenced against the
[`sirkirby/unifi-mcp`](https://github.com/sirkirby/unifi-mcp) project. No code
was copied; the implementation here is an independent FastMCP + httpx build.

[0.22.0]: https://github.com/pete-builds/mcp-unifi/releases/tag/v0.22.0
[0.5.0-rc.1]: https://github.com/pete-builds/mcp-unifi/releases/tag/v0.5.0-rc.1
[0.4.0]: https://github.com/pete-builds/mcp-unifi/releases/tag/v0.4.0
[0.3.0]: https://github.com/pete-builds/mcp-unifi/releases/tag/v0.3.0
[0.2.0]: https://github.com/pete-builds/mcp-unifi/releases/tag/v0.2.0
[0.1.0]: https://github.com/pete-builds/mcp-unifi/releases/tag/v0.1.0
