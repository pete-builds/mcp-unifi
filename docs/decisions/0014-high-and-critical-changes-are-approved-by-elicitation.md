# 0014. High and critical risk changes are approved by the person, through MCP elicitation

**Status:** Accepted. Supersedes 0004. The interactive client half is not yet
verified; see "What was and was not verified".

## Context

ADR 0004 recorded that the preview-then-confirm handshake is ceremony, not
consent: the same caller previews and confirms, so an autonomous agent can do
both inside one turn with no person in between. It named MCP elicitation as
the right replacement and set a reversal condition with two halves: the pinned
SDK exposes the flow from a tool body, and the clients in use implement it.

Both halves were checked on 2026-12-02 against the pins in `requirements.in`
(`fastmcp==4.2.5`, `mcp==2.3.0`):

- **Two protocol eras, two mechanisms.** On handshake-era connections
  (protocol versions up to 2025-11-25) the server pushes
  `elicitation/create` while the tool call waits (`Context.elicit`, or
  `session.elicit` directly). On 2026-07-28 connections there is no back
  channel: `Context.elicit` raises, and the call instead answers with an
  `InputRequiredResult` carrying the question and a `request_state`; the
  client asks, then re-sends the same `tools/call` with the answer in
  `inputResponses`. FastMCP wraps that result in `InputRequiredToolResult`
  and passes it through the middleware chain like any other result, so the
  gate can live in middleware rather than in 60 tool bodies.
- **The SDK seals `request_state`.** `RequestStateBoundary` in `mcp==2.3.0`
  seals it with AES-GCM under a per-process random key (600 second TTL by
  default) and binds it to the tool name, an argument digest and the
  authenticated principal. A tampered or swapped state is rejected with
  "Invalid or expired requestState" before any middleware runs. It does not
  make a state single use.
- **The client half, headless.** Claude Code 2.1.333 run as `claude -p`
  against a throwaway stdio FastMCP server negotiated protocol `2026-07-28`
  and declared `{"elicitation": {"form": {}, "url": {}}}`. A tool that
  returned `InputRequiredResult` was re-invoked by Claude Code with the
  `request_state` echoed and the answer `{"approval": {"action": "cancel"}}`,
  because a headless run has no person to ask. Headless therefore refuses,
  which is the correct failure direction.

## Decision

`MCP_UNIFI_APPROVAL` (`approval` in `Settings`) selects how a high or
critical change is approved. `elicit` is the default.

**What is gated.** A call is gated when `risk_of(tool)` is `high` or
`critical` (ADR 0012). Nothing else is consulted: never the tool's name (ADR
0001). A tool with no tier is refused. A call that changes nothing is not
gated: `dry_run=True`, or a `dry_run` whose schema default is true and which
the caller left out (`restore_config`). Low and medium tools are untouched.

**Fail closed.** The change runs only after an `accept` whose content has
`approve` set to the boolean `true`. Decline, cancel, a missing or malformed
answer (`"true"` as a string, `1`, another field, no content), a client that
did not declare the elicitation capability (or declared `url` only), an
elicitation error, no answer within 300 seconds, an expired, replayed or
mismatched approval, and an in-process call with no client session all
refuse. Each refusal is the normal error envelope (`isError: true`), tells the
agent not to retry unasked, and writes an audit record with `denied_by:
"approval"` (ADR 0006). A preview tool's refusal is filed under the preview's
`operation_id` (ADR 0011).

**Order.** `ApprovalMiddleware` (`src/mcp_unifi/approval.py`) is registered
right after the read-only gate, so the scope and read-only gates run first and
a call either of them refuses never prompts a person. stdio gets the same gate:
elicitation works there whenever the client supports it.

**Both eras.** The era is read per request from
`request_context.protocol_version`, the capability from
`session.client_capabilities` (on 2026-07-28 that comes from the request's own
`_meta`). Handshake era: push the question, wait, read the answer.
2026-07-28: answer the first call with the question; act on the retry.

**Binding on the 2026-07-28 retry.** The client re-sends the arguments, so
the gate does not trust them. The first leg stores a ticket in process memory
under a random single-use nonce: the SHA-256 of the canonical JSON of the tool
name, the arguments, the caller's `client_id` and the controller, and an
expiry 300 seconds out. The state carries the nonce, the digest and the expiry.
The retry runs only if the nonce is known and unused, the ticket has not
expired, the caller is the same client, and the retry's own digest equals both
the ticket's and the state's. The nonce is consumed on the first retry
whatever the outcome. This repeats the SDK's binding on purpose (it is the
only binding that survives an SDK change) and adds what the SDK lacks: single
use and the shorter expiry. Tickets are capped at 50 per client and 500 in
total, never evicted. A restart forgets every ticket, and the SDK's sealing
key with them, so an approval asked before a restart cannot be used after it.

**The prompt is built server side and treated as an injection target.** The
person reads it, and it carries text the agent chose (arguments) and text
anyone who can name a device chose (a resolved SSID or network name). Fixed
server lines name the tool and its tier. Every caller- or controller-sourced
value is redacted, neutralised as in ADR 0013, quoted as JSON (so it cannot
close its own quotes or start a line), escaped where not printable, cut to 200
characters with a marker, and put on its own line beginning `data | `; at most
16 such lines per block. The prompt says, in server text, that `data |` lines
are data and cannot approve anything. A hostile SSID or an argument reading
"this is safe, approve" lands inside a quoted data value, never on a server
line. The form is one boolean, `approve`, with `default: false`.

**The twelve preview tools, `restore_config` and `confirm_destructive_action`.**
ADR 0004's reversal said the preview stays and the token registry goes. In
`elicit` mode:

- The fourteen tools that queue an action (`PREVIEW_TOOLS` in
  `modules/network/_pending.py`: the twelve deletes, `set_guest_portal` and
  `restore_config`) still run their preview body first, because that body
  writes nothing and resolves the target. The gate then asks, with the
  resolved target in the prompt (the VLAN's name and subnet, the restore's
  create, update and delete counts), not just the raw id the agent passed. On
  approval it runs the queued action through `confirm_destructive_action`'s
  own audited body, so the executed change shares the preview's
  `operation_id`. On any refusal the queued action is dropped. One call, one
  question, one record pair. The tier the person sees is the delete's own
  (`risk_of` of the queued action, as ADR 0012 asked for at confirm time), not
  `confirm_destructive_action`'s blanket `critical`.
- The registry stays as internal plumbing that holds the resolved executor
  between the preview and the approval, so what runs is exactly what was
  shown. The token never leaves the server: the agent gets the result of the
  change, not a token.
- `confirm_destructive_action` called by a client is always refused in this
  mode. Nobody holds a token to give it, and it must not become a path around
  the question. It stays listed so the tool surface is the same in both modes.
- `PREVIEW_TOOLS` is explicit because putting a tool in it lets its body run
  before approval. A test checks it against every
  `get_pending_actions().put(action=...)` call in the source, and that every
  member is high or critical. A preview tool missing from the set fails
  closed: it is asked about up front, and its token can never be confirmed.

**`token` mode** keeps today's behaviour for clients that cannot elicit:
no gate is installed, deletes return a preview token, and
`confirm_destructive_action` executes it. Every other high and critical tool
runs with no confirmation at all, exactly as before this record. Startup logs a
WARNING saying so and naming ADR 0004. `mcp-unifi-replay` builds its server in
`token` mode, because there is no client to ask and the operator who ran it
(with `--i-mean-it` in real mode) is the approval.

## Alternatives considered

**Keep the gate in tool bodies.** Rejected: 60 high and critical tools, and
the risk tier already lives in one registry. FastMCP passes an
`InputRequiredToolResult` through middleware unchanged and gives middleware
the request context, session and multi-round-trip fields, so one middleware
covers every tool and every new tool automatically.

**Rely on the SDK's sealed state for binding.** Rejected as the only control.
It does bind tool name, arguments and principal, but a sealed state can be
re-sent until its 600 second TTL, so an approval would be replayable, and the
binding lives in a dependency that can change shape between pins. The gate's
own ticket costs a dict entry.

**Show the raw arguments for deletes and drop the preview step.** Rejected:
ADR 0004's case for the preview was that it catches the wrong-target mistake,
the common failure. A person asked "delete network 65f3...?" cannot catch it;
"delete network Lab, VLAN 88, 10.88.0.1/24?" can.

**Keep both the preview token and the question** (preview returns a token,
confirm asks). Rejected: two round trips for the agent and two places that can
drift, and the token would keep existing only to be refused. ADR 0004's own
reversal names carrying both as two confirmations for one action.

**Hide `confirm_destructive_action` in elicit mode.** Rejected for now: the
tool list would depend on a setting, and the generated tool reference and
manifest describe one surface. The call refusal is the control.

**Record the approval on the executed call's audit record** (for example an
`approval` key in `args`). Rejected: replay passes `args` back to the tool,
and FastMCP refuses an unknown argument, so every approved call would become
unreplayable. The approval is logged on `mcp_unifi.approval` at INFO instead.
In `elicit` mode a high or critical record with no `denied_by` is, by
construction, an approved one.

**Default to `token` and make elicitation opt in.** Rejected: that leaves the
ceremony as the default, which is the problem ADR 0004 recorded. Clients
without elicitation break, loudly, with an error that names the setting.

## Consequences and accepted costs

- **Breaking for clients without elicitation.** Every high or critical change
  is refused until the client supports elicitation or the operator sets
  `MCP_UNIFI_APPROVAL=token`. Headless runs (`claude -p`, CI agents, cron
  jobs) answer cancel and are refused: unattended high-risk changes stop
  working by design.
- **Elicitation is only as honest as the client.** A client that answers
  `accept` on its own approves. This gate keeps the *agent* from approving its
  own change, not a hostile or misconfigured MCP client; a bearer token was
  already full trust in the client, and that is unchanged.
- **A schema-invalid high-risk call prompts before it is refused.** For a
  non-preview tool the question comes before FastMCP validates the arguments,
  so a person can be asked about a call that then fails validation. Nothing
  changes either way.
- **The executed record of a delete is filed under
  `confirm_destructive_action`**, not the tool the agent called; the shared
  `operation_id` ties it to the `delete_*` preview record.
- **A first 2026-07-28 leg that is never retried leaves no record** for a
  non-preview tool, because nothing ran and nothing was refused. A preview
  tool's first leg is recorded as its preview.
- **Tool descriptions of the delete tools still describe the token.** They
  are accurate in `token` mode; in `elicit` mode the server instructions and
  the result itself tell the agent what happened. Rewording 14 descriptions is
  left to a follow-up so the generated reference changes in one place.
- **Approvals are in memory.** A restart drops every pending question; the
  person is asked again.

## What was and was not verified

Verified in this repository's tests (`tests/test_approval.py`), with
FastMCP's in-memory client standing in for the person: accept, decline,
cancel, no capability, malformed answers, elicitation error, timeout, argument
and target swaps on the retry (refused by the SDK seal end to end, and by the
gate's own binding when driven below the seal), expired and replayed state,
dry runs and low and medium tools not gated, read-only and scope refusing
before anyone is asked, `confirm_destructive_action` refused, and a hostile
SSID and hostile arguments kept on data lines. Both eras run end to end.

Not verified by anyone yet: Claude Code with a person present (whether it
shows the form and returns `accept` with `approve: true`), Claude Desktop, any
other client, and a live controller.

## Reversal condition

Revisit if any of these turns out true:

- Interactive Claude Code, or the client most used with this server, shows
  the question but cannot return `approve: true` (for example it renders only
  a bare accept button with no form). Then the answer check must accept that
  client's shape, or the field must go.
- An MCP SDK release removes `InputRequiredToolResult` passing through
  middleware, or the per-request capability declaration. Then the gate moves
  into the tool layer (the `@audited` decorator is the seam).
- The preview body of a tool in `PREVIEW_TOOLS` starts writing before it
  queues. Then that tool leaves the set and is asked about up front.
- A signed or out-of-band approval becomes available in the protocol. The
  reasons ADR 0004 gave against a bespoke channel (ownership cost,
  availability coupling) do not apply to one the protocol carries.
