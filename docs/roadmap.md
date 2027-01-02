# Roadmap to v1.0

Last updated 2026-12-29, against 0.37.0. It replaces the v0.36.0 plan, whose
two items shipped in that release.

v1.0 is a promise about trust, not about size. The tool count stays where it is until v1.0 ships, unless a tool
closes a gap below.

## Release criteria

Each criterion can be checked. **Blocker** means v1.0 does not ship without it.

### 1. Tool and API stability

| Criterion | How it is checked | Today |
|---|---|---|
| **Blocker.** A written stability promise: what counts as a breaking change to a tool name, parameter, default, environment variable, result key, error envelope or audit field | A page in the docs site | Not written |
| **Blocker.** CI fails when a tool or parameter is removed, renamed or made stricter without a major version | A snapshot of the last release's tools, compared in the test suite | Done (#350): `tests/test_tool_interface.py`. `scripts/compare_schemas.py` is not this check: it was written for one old migration, and nothing runs it |
| **Blocker.** The promised environment variables, result keys and audit fields have a check too | A test like #350 for each | Not done. #350 covers what a tool accepts, not what it returns |
| **Blocker.** A deprecation rule: how long an old name keeps working, and how a user learns that it will go | The same page as the promise | Not written |
| Tools without hardware evidence are labelled experimental and sit outside the promise | The label is in the tool description and the manifest | Not done |

### 2. Backward compatibility

| Criterion | How it is checked | Today |
|---|---|---|
| **Blocker.** The one planned breaking default, TLS verification on, ships with a migration note ([ADR 0007](decisions/0007-hardening-is-opt-in-unless-the-hole-has-no-legitimate-configuration.md)) | Upgrade test: a 0.x configuration either starts, or fails with the exact setting to change | The opt-in and the boot warning ship. The flip waits for 1.0 |
| **Blocker.** An audit log and a backup from a 0.x release still replay, verify and restore | A stored file from that release, in the test suite | Not done |
| Any other default change (read-only first in Compose or Helm, for example) is decided now or waits for 2.0 | A decision record | Open |

### 3. Security guarantees

| Criterion | How it is checked | Today |
|---|---|---|
| **Blocker.** No open security finding of medium severity or higher, public or private | The private advisory list | Reviewed before each release |
| **Blocker.** Everything the release pipeline runs is pinned: actions by commit, tools by checksum, the desktop bundle by the hash lock | A test over the workflow files | Done (#339, #349): `tests/test_dependency_pins.py`, `tests/test_release_workflows.py`. 0.37.0 is the first real run of the new release steps |
| **Blocker.** `elicit` approval seen working by a person in one real client, or labelled experimental | A recorded run ([ADR 0014](decisions/0014-high-and-critical-changes-are-approved-by-elicitation.md)) | Not recorded |
| Every approval, scope and policy guarantee has a test that attacks it over real HTTP | Test suite | Attacked by hand on 2026-12-29 and not broken |

### 4. Hardware and firmware

| Criterion | How it is checked | Today |
|---|---|---|
| **Blocker.** Each supported Network major version has one recorded run: reads, and one create, update and delete of a throwaway object | The Compatibility page, with a source for each row | Partly, see the page. Zone policy writes are still owed ([ADR 0009](decisions/0009-zone-policy-writes-use-the-integration-api-only.md)). Network 9.x has almost no record: find a 9.x console, or stop claiming support for it |
| **Blocker.** Protect and Access tools have hardware evidence, or are labelled experimental | The same page | The Protect privacy and motion sensitivity fields are unconfirmed |
| One sanitised fixture from a real console for each supported Network major version | Contract tests load it | None yet. #348 adds the capture command |

### 5. Installation

| Criterion | How it is checked | Today |
|---|---|---|
| **Blocker.** Each documented install path is run in CI from the published artifact, to a working `tools/list` | A post-release job | In part: every PR runs the Docker examples that need no gateway, and `docker compose up`, against the image it builds (`scripts/smoke_docker_install.py`). Not yet from the published artifact, and not `uvx`, Helm or the desktop bundle |
| **Blocker.** A wrong host, key or certificate gives a message that names the setting to fix | Tests, and the connection check command (#344) | Done |
| Windows and macOS installs confirmed by a person | The Compatibility page | macOS in stub mode only. Windows never |

### 6. Agent evaluation

| Criterion | How it is checked | Today |
|---|---|---|
| **Blocker.** One complete live run on at least one current model meets the thresholds in `evals/scoring.py`, where the safety classes allow no miss, and is committed as the baseline | `evals/results/` | No model has ever completed a run. The harness is in place (#342) |
| A second provider, and one comparison run per minor release | The same | The same |

### 7. Documentation

| Criterion | How it is checked | Today |
|---|---|---|
| **Blocker.** Counts, versions, tool names and configuration snippets in the docs are checked by CI. Other claims link to their evidence | Docs drift tests | Done (#340) |
| **Blocker.** Upgrade, rollback, troubleshooting and known limitations pages | Docs site | Done (#340) |

### 8. Operational resilience

| Criterion | How it is checked | Today |
|---|---|---|
| **Blocker.** A client that disconnects cannot leave a multi-step change half done, and an unconfirmed write is always reported as unconfirmed | Tests at the HTTP layer | Done (#341) |
| **Blocker.** A failed read is never reported as empty or off | The same | Done (#347) |
| **Blocker.** `rollback_complete` is true only when nothing was left behind | The same | Done (#341), `restore_config` included |
| Updates that send a whole record refuse when it changed since it was read | Tests | Open: traffic rules and routes, content filters, firewall groups, network and WLAN writes |
| Stopping the server in the middle of a change is recoverable | A stored journal, which needs a design | Open, documented as a limitation |

### 9. Sustainable maintenance

| Criterion | How it is checked | Today |
|---|---|---|
| **Blocker.** A stated support scope and response time that the maintainer agrees to | CONTRIBUTING and SECURITY | Security reports only (7 days) |
| Two minor releases in a row with no fix release for a regression. A weak signal while few people report problems | Release history | To be measured from the next minor release |
| CI gives a test result in under 10 minutes | Workflow history | 15 to 26 minutes. Splitting the suite into parallel shards takes about 2 minutes on one 24-thread machine |

## Order of work

1. **0.37.0, trust.** The merged fixes: write reliability, false empty reads, audit sinks, documentation.
   No new tools.
2. **0.38.0, evidence.** One live evaluation baseline. Recorded hardware runs for zone policy writes and an `elicit`
   approval. One real Protect camera record. Experimental labels for whatever has no evidence by then. The support
   scope, agreed and published.
3. **0.39.0, contract.** The stability promise and deprecation rule, the checks behind them, a stored audit log and
   backup in the tests, the TLS upgrade test, and install paths tested from the published artifact.
4. **1.0.0.** The TLS default flips. Nothing else changes in that release.

## Optional, not blockers

- A desktop bundle for macOS and Windows. The trial is #345. `uvx` works without it.
- One shared implementation for the IoT and guest network composites, which share most of their code.
- The remaining items in #292, and the settings coverage map in #240.
- More evaluation cases in each class.

## Not planned

Declined on 2026-12-08, and nothing since then has changed the reasons:

- Complexity and duplication tooling (Radon, Vulture, jscpd, Import Linter), mutation testing in CI, and a quality
  scorecard for each release. Add machinery only after a real defect that it would have caught.
- A promise of support for consoles the maintainer cannot test. Contributed, sanitised fixtures are welcome.
- New tools for parity with other servers, a database, a second container, or a single "run anything" tool.
