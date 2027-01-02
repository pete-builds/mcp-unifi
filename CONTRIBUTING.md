# Contributing

Thanks for the interest. `mcp-unifi` is a personal project but PRs are welcome, especially bug fixes and support for consoles not yet covered. You can help without writing code: a [compatibility report](https://github.com/pete-builds/mcp-unifi/issues/new/choose) from your console tells the project something its own tests cannot.

## Before you open a PR

- For non-trivial changes, open an issue first to discuss the approach. Saves both of us time if there's a design constraint you can't see from the outside.
- Every public tool needs a verb-first description with `Side effects:` (or, for a write, a `Mutates controller state (dry_run=True previews):` line), `Rollback:` (if composite), `Example:`, and a `dry_run` reference if destructive. See existing tools in `src/mcp_unifi/modules/` for the pattern.
- Every client pays for every description on every session, so write for the agent about to call the tool: what it changes, what it refuses, what can be lost, and the return shape it needs. History, implementation notes and long reference text belong in the docs site. The first line is the selection summary; keep it stable. `tests/test_tool_descriptions.py` caps the length; `python scripts/measure_tool_surface.py` reports the `tools/list` cost.
- Every tool that changes configuration needs `dry_run` support and an audit-log entry.
- Composite tools need a property test that exercises the rollback path. See `tests/network/test_composites_rollback.py`.
- Tests use stub mode or mocked HTTP. Never point the test suite at a real console.
- Test fixtures made from a real console's answer must be sanitized: see [Reporting](#reporting-bugs-and-compatibility).

## Development loop

```bash
# Create + activate a venv (Python 3.13+ required)
uv venv && source .venv/bin/activate

# Install with hash-locked deps
uv pip sync requirements-dev.lock
uv pip install -e . --no-deps

# Test suite. CI fails below 80% coverage.
pytest

# Lint and type-check, with the same scope as CI
ruff check src tests evals scripts/probe_integration_api.py scripts/smoke_docker_install.py
ruff format --check src tests evals scripts/probe_integration_api.py scripts/smoke_docker_install.py
mypy src/mcp_unifi evals scripts/probe_integration_api.py scripts/smoke_docker_install.py

# After changing a tool's name, parameters or description. Then name a new tool or
# setting in docs/site/src/content/docs/reference/coverage.md; a test checks it.
python scripts/generate_tool_manifest.py

# Run the server in stub mode against a local Claude. The default compose file
# pulls the published image, so build from source with the example file. It
# needs a .env, and the HTTP transport needs MCP_UNIFI_AUTH_TOKENS in it
# (`openssl rand -hex 32` makes a token).
cp .env.example .env
docker compose -f docker-compose.example.yml up --build
```

Stub mode is the default; you do not need a UniFi gateway to develop or run the test suite.

## Reporting bugs and compatibility

Use the [issue templates](https://github.com/pete-builds/mcp-unifi/issues/new/choose). Most bugs here came from one console or one firmware returning a different shape, so these four facts matter most:

- Console model: `get_console_info`, or the UniFi app.
- UniFi OS version and Network version: `get_system_info` returns `console_display_version` (UniFi OS) and `version` (Network).
- mcp-unifi version: the tag you installed, or `/health` on HTTP.
- The MCP client you used, and its version.

Before you post anything, replace these with placeholders: API keys, tokens, passphrases, public IP addresses, MAC addresses, serial numbers, SSIDs, email addresses, device, client and location names, and people's names. The server masks secrets in its answers but not names and addresses. Use the same placeholder for the same value, so links between records survive.

[Troubleshooting](https://pete-builds.github.io/mcp-unifi/guides/troubleshooting/) lists the known error messages. Report a security problem [privately](SECURITY.md), never as an issue.

## What to expect

This is a personal project with one maintainer. Security reports have a stated response time in [SECURITY.md](SECURITY.md); issues and pull requests have none. Fixes go into the next release, not into older ones.

## Release procedure

`release.yml` refers you here, so here it is.

A release is cut by pushing a `v*.*.*` tag. Before that tag exists, **every
version surface must already say the new version in a merged commit**. The
release workflow verifies all seven and fails closed if any disagree, because
tags v0.10.0 through v0.16.0 shipped misreporting their own version when the
bump happened inside the runner instead.

The surfaces, all bumped together:

| Surface | Field |
| --- | --- |
| `pyproject.toml` | `version` |
| `src/mcp_unifi/__init__.py` | `__version__` |
| `manifest.json` | `version` |
| `server.json` | `version` **and** `packages[0].identifier` (the `ghcr.io/…:X.Y.Z` pin) |
| `docker-compose.yml` | the `image:` tag |
| `charts/mcp-unifi/Chart.yaml` | `appVersion` |

Plus one the workflow does *not* check: `charts/mcp-unifi/Chart.yaml`
`version`, the chart's own semver. chart-releaser runs with
`CR_SKIP_EXISTING: "true"`, so leaving it alone means the chart silently is
not republished. Bump it whenever the chart or the app version changes.

And the pinned install commands: every
`git+https://github.com/pete-builds/mcp-unifi@vX.Y.Z` in `README.md` (the
"Install in Claude" section) and the docs site. The release workflow does not
read them, but `tests/test_docs_drift.py` fails the release PR if any of them
names a version other than `pyproject.toml`'s.

`CHANGELOG.md` needs a literal `## [X.Y.Z] - YYYY-MM-DD` heading. The workflow
extracts that section verbatim as the GitHub release body and aborts if it is
missing or empty, so rename `## [Unreleased]` rather than adding a heading
beneath it.

Steps:

```bash
git checkout -b release/X.Y.Z
# bump the surfaces above; rename the Unreleased heading
git commit -am "release: X.Y.Z"
# open the PR, let CI go green, merge it
git checkout main && git pull
git tag vX.Y.Z && git push origin vX.Y.Z
```

The tag fans out to three workflows: `release.yml` (multi-arch build, cosign
keyless signature, SLSA provenance, SBOM, `.dxt` bundle, GitHub release),
`helm-release.yml`, and `publish-mcp.yml` (MCP Registry, which polls GHCR for
up to 30 minutes waiting on the image the release build is still producing).

## Scope

Currently in scope: Network module, Protect module, Access module (read-only: writes wait for session-token auth), the safety substrate (dry-run, audit, rollback), and distribution. **Out of scope** for now: UniFi Drive, UniFi Talk. Open an issue if you want to discuss adding one of these as a new module.

## License

Contributions are MIT-licensed, same as the rest of the project.
