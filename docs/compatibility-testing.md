# Compatibility testing

UniFi changes its local API between Network versions and does not announce it. This page says how you can add your console to the tests without sharing your site.

What has been checked on which console, and what is not known, is on the [Compatibility page](https://pete-builds.github.io/mcp-unifi/reference/compatibility/). A recording from your console is worth more than a row on that page, because the test suite replays it on every change.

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
2. If an entry on that list is a UniFi field, model or setting, and not something you typed, add `--allow NAME` and run again. An entry marked `(not shown)` could be private, so the command names only its field. New field names are the most useful part of a recording.
3. Open the file and read all of it.
4. Attach it to an issue, or open a pull request that adds it to `tests/fixtures/consoles/`.

## What is in the file

The rule is that text is removed unless something keeps it.

| In your console | In the file |
|---|---|
| Passphrases, keys, tokens, PINs, every `x_` field, even with `--allow` | `<redacted>` |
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

Lists are cut to five entries, one of them the gateway, and `total` gives the original length. `synthetic` is true only for a file that did not come from a console. `tests/fixtures/consoles/synthetic-stub.json` is one: it comes from the stub, shows the format, and proves nothing about hardware.

A change that an old loader would misread gets a new `format_version`.

## From a file to a test

Put the file in `tests/fixtures/consoles/` and name it after the console and version. Nothing else is needed: `tests/test_console_capture.py` finds it and

- repeats the check that no private text is left,
- serves it to the real client and calls every read tool it covers,
- fails if a tool loses a record, or reports an error for a route your console answered.

A route your console does not have is not a failure. The test then expects the tool to say so.

The first check uses the words in this project's source. If a later change to the source removes a UniFi word that a recording uses, the test names the word. Add it to `allowed` in that file.

If the recording shows a bug, add a test for that behaviour next to the fix, and name the console and version in it.

## Writes

No test writes to a real console, and nobody should be asked to run one that does. A recording cannot prove a write. Writes are checked in four other ways:

1. The request is compared with the documented body, against a mocked console.
2. A tool reads the record back after a write and reports a field the console dropped or changed.
3. `dry_run=True` shows the change first.
4. A contributor who wants a change may confirm it on their own console, by their own choice, with a record made for the purpose. Issue #124 did this with a reservation for a made-up MAC address. The result goes in the issue and on the Compatibility page.
