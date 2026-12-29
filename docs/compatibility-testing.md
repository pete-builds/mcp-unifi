# Compatibility testing

UniFi changes its local API between Network versions and does not announce it. This page says what has been checked on real hardware, and how you can add your console to the tests without sharing your site.

There is no compatibility matrix. The maintainer owns one console, a UCG-Fiber. A recording from your console is worth more than a row in a table, because the test suite replays it on every change.

## What is known

Each line is a check somebody made on a real console and wrote down in the changelog, an issue or a test. A version that is not listed has not been checked. It may well work.

| Console | Network version | What was checked | Source |
|---|---|---|---|
| UCG-Fiber | 10.4.57 | Statistics, routes, traffic rules and content filters read; IPv6 prefix delegation written | Changelog, `tests/network/test_ipv6.py` |
| UCG-Fiber | 10.5.67 | The old event and alarm routes are gone (404 and 400) | `tests/network/test_system_log.py` |
| UCG-Fiber | 10.6.101 | The zone firewall routes answer an empty list on a legacy firewall site | Changelog |
| UCG-Fiber | 10.6.106 | Integration API routes read; a test network and WLAN created, renamed and deleted | ADR 0005, ADR 0008 |
| UCG-Fiber | 11.0.99 | Ids are UUIDs; mDNS settings read | `tests/test_stub_id_shapes.py`, `tests/network/test_mdns.py` |
| UCG-Fiber | 11.1.61 | How a port forward links to its firewall policy | Issue #327 |
| UDM-SE | 10.6.97 | Zone firewall audit, 77 policies in 6 zones | Issue #112 |
| UDM-SE | 11.1.47 | Client renamed and cleared; DHCP reservation updated | Issue #219 |
| UDM-SE | 11.2.51 | Port forwards matched to their policies | Issue #327 |
| UDM Pro Max | 10.6.101 | DHCP reservation removed; Protect cameras read through the Integration API | Issue #124 |

Known limits:

- From Network 11.0.97 every site uses the Zone-Based Firewall. The legacy rule tools refuse to write there.
- `list_alarms` has not been checked on Network 11.
- No check on a UXG gateway is on record.

## Record your console

The recorder sends GET requests only. It reads the lists the server reads, removes what identifies your site, and prints a JSON file. It never writes to the console.

You need the same environment variables the server uses. In a running container they are already set:

```bash
docker exec -i mcp-unifi python - --capture --console UDM-SE \
  < scripts/probe_integration_api.py > udm-se-11.1.47.json
```

From a checkout with the package installed:

```bash
python scripts/probe_integration_api.py --capture --console UDM-SE > udm-se-11.1.47.json
```

Then:

1. Read the messages on your terminal. They list field names and settings this project does not know. They stay on your terminal: do not paste them.
2. If an entry on that list is a UniFi field or setting, and not something you typed, add `--allow NAME` and run again. New field names are the most useful part of a recording.
3. Open the file and read all of it.
4. Attach it to an issue, or open a pull request that adds it to `tests/fixtures/consoles/`.

## What is in the file

The rule is that text is removed unless something keeps it.

| In your console | In the file |
|---|---|
| Passphrases, keys, tokens, PINs, every `x_` field | `<redacted>` |
| MAC addresses, serials written as a MAC | `02:00:00:…`, numbered |
| Record ids | Numbered ids of the same kind |
| Private addresses | A numbered `10.x.y` network with the same last part |
| Public addresses | An address from a test range |
| Names, SSIDs, notes, hosts, emails, places, messages | `text-1`, `text-2` |
| Any text this project's source does not contain | `text-N`, or `field-N` for a field name |
| Decimals, timestamps, large counters | A fixed number |
| On/off flags, numbers up to 65535, versions, ports | Kept |

The same value always gets the same replacement, so a client still points at its access point.

A second check then reads the result without trusting the first. If it finds one piece of text it cannot explain, or your API key, the command prints nothing and exits with 3.

Small numbers are kept, because VLAN ids, channels and ports are the point of a recording. That is one reason to read the file.

## Format

```json
{
  "format": "mcp-unifi-capture",
  "format_version": 1,
  "synthetic": false,
  "console": "UDM-SE",
  "allowed": [],
  "network_version": "11.1.47",
  "responses": [
    {"method": "GET", "path": "/api/s/{site}/stat/health", "status": 200, "total": 5, "body": {}}
  ]
}
```

Lists are cut to five entries, and `total` gives the original length. `synthetic` is true only for a file that did not come from a console. `tests/fixtures/consoles/synthetic-stub.json` is one: it comes from the stub, shows the format, and proves nothing about hardware.

A change that an old loader would misread gets a new `format_version`.

## From a file to a test

Put the file in `tests/fixtures/consoles/` and name it after the console and version. Nothing else is needed: `tests/test_console_capture.py` finds it and

- repeats the check that no private text is left,
- serves it to the real client and calls every read tool it covers,
- fails if a tool returns an error or loses a record.

If the recording shows a bug, add a test for that behaviour next to the fix, and name the console and version in it.

## Writes

No test writes to a real console, and nobody should be asked to run one that does. A recording cannot prove a write. Writes are checked in four other ways:

1. The request is compared with the documented body, against a mocked console.
2. A tool reads the record back after a write and reports a field the console dropped or changed.
3. `dry_run=True` shows the change first.
4. A contributor who wants a change may confirm it on their own console, by their own choice, with a record made for the purpose. Issue #124 did this with a reservation for a made-up MAC address. The result goes in the issue and in the table above.
