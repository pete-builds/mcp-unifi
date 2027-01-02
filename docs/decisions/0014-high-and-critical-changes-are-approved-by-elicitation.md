# 0014. High and critical risk changes are approved by the person, through MCP elicitation

**Status:** Accepted. Supersedes 0004. The interactive client half is not yet
verified; see "What was and was not verified".

**Amended 2026-12-05 (release 0.34.0): elicitation is opt-in.** The owner
chose to ship approval by elicitation behind `MCP_UNIFI_APPROVAL=elicit` and
keep `token` as the default, so an upgrade from 0.33.0 changes nothing for
existing clients. Everything below describes the `elicit` mode as built. The
startup WARNING that `token` is ceremony, not consent, is now one INFO line
that says so and names the opt-in: packagers pass `token` explicitly, so a
warning would fire on every stock install.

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
critical change is approved. `elicit` was the default as first written; since
the 2026-12-05 amendment `token` is the default and `elicit` is opt-in.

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
mismatched approval, a controller name that does not resolve, a change too
big to show whole, and an in-process call with no client session all
refuse. Each refusal is the normal error envelope (`isError: true`), tells the
agent not to retry unasked, and writes an audit record with `denied_by:
"approval"` (ADR 0006). A preview tool's refusal is filed under the preview's
`operation_id` (ADR 0011).

**Before anyone is asked.** A name no tool is registered under is refused by
the gate with FastMCP's own unknown tool error, with no approval record, as in
`token` mode, and is never passed on; a registered tool with no tier is
refused. The arguments are then checked against the tool's input schema
without running it, by a validator built from the tool's own signature the way
FastMCP builds its own, around a function that does nothing. A call the schema
refuses gets the normal schema refusal and one `denied_by: "schema"` record,
and nobody is asked: a person is never shown a change that could not run.

**Order.** `ApprovalMiddleware` (`src/mcp_unifi/approval.py`) is registered
right after the read-only gate, so the scope, per-client policy (ADR 0015) and
read-only gates run first, in that order, and a call any of them refuses never
prompts a person. stdio gets the same gate:
elicitation works there whenever the client supports it.

**Both eras.** The era is read per request from
`request_context.protocol_version`, the capability from
`session.client_capabilities` (on 2026-07-28 that comes from the request's own
`_meta`). Handshake era: push the question, wait, read the answer.
2026-07-28: answer the first call with the question; act on the retry.

**Binding on the 2026-07-28 retry.** The client re-sends the arguments, so
the gate does not trust them. The first leg stores a ticket in process memory
under a random single-use nonce: the SHA-256 of the canonical JSON of the tool
name, the arguments, the caller's `client_id` and the controller the call
resolves to, and a deadline 300 seconds out. The state carries the nonce and the
digest. A question ends when either of two clocks says so: the system clock,
which can be set back, or the monotonic clock, which can stand still while the
computer sleeps. A clock set forward can only mean asking again.
The retry runs only if the nonce is known and unused, the ticket has not
expired, the caller is the same client, and the retry's own digest equals both
the ticket's and the state's. The nonce is consumed on the first retry
whatever the outcome. This repeats the SDK's binding on purpose (it is the
only binding that survives an SDK change) and adds what the SDK lacks: single
use and the shorter expiry. Tickets are capped at 50 per client and 500 in
total, never evicted. A restart forgets every ticket, and the SDK's sealing
key with them, so an approval asked before a restart cannot be used after it.

**A question nobody answers is recorded.** On 2026-07-28 the first leg ends
the call, so a client that closes the prompt and never retries would leave
nothing behind. When a ticket expires unanswered the gate records it once,
as a `denied_by: "approval"` refusal and drops the queued action. Every
question has an `operation_id`: the preview's for a preview tool, a fresh one
otherwise, and every refusal of that question is filed under it. A ticket
keeps only a redacted snapshot of the arguments, bounded to 8192 characters
(so a `backup_json` of several megabytes is never held), and the record is
written from that; the digest still binds the retry.

The records are written by one recorder task the gate owns, started by a
single timer armed for the next expiry, never inside a tool call: a call
through the gate only re-arms the timer, it never waits for the recorder. A
ticket leaves the store only after its record is written. The recorder claims
one expired ticket, drops its queued action, writes the record, and then
removes the ticket. A write that fails, or a recorder cancelled mid-write
(natively or by anyio), leaves the ticket, which the next run records; nothing
is shielded, and after a failed or cancelled run the recorder waits 30 seconds
before trying again, with no tool call needed to wake it. A ticket whose write failed goes to the back, so one record that
can never be written does not hold up the others. The write has no time limit of its own. The file sink writes in
a thread that no cancel can stop, so a recorder that gave up waiting would
release the audit lock while its record was still landing: the record would
arrive after a later one, which the chain verifier reports as reordered, and
the ticket, looking unwritten, would be recorded again. The recorder is on no
request's path, so it waits. A stalled audit sink then holds the audit lock
exactly as it does for any other record: while it is stuck, every audit
write, the recorder's included, waits for it.

Until the recorder claims it, a retry that arrives after the expiry takes its
own expired ticket and is refused as expired, and that refusal is the
question's one record. A retry that arrives while the record is being
written, or after it, is refused as a separate call, a second record, filed
under the same `operation_id`: the gate remembers each recorded question for
600 seconds (the SDK's own state lifetime), at most 500 of them, oldest
dropped first.

**The prompt is built server side and treated as an injection target.** The
person reads it, and it carries text the agent chose (arguments) and text
anyone who can name a device chose (a resolved SSID or network name). Fixed
server lines name the tool and its tier. Every caller- or controller-sourced
value is quoted as JSON (so it cannot close its own quotes or start a line),
every character that would not render as itself is shown as a JSON escape
(`\t`, `\u200b`, a surrogate pair past U+FFFF): anything `str.isprintable`
rejects, every format character (category Cf), the variation selectors, and
the printable blanks (the Hangul fillers U+115F, U+1160, U+3164, U+FFA0, the
braille blank U+2800, the combining grapheme joiner U+034F, the Khmer
inherent vowels U+17B4 and U+17B5, and the Mongolian free variation selectors
U+180B to U+180D and U+180F). It is put on lines beginning
`data | `. It is not neutralised as ADR 0013 neutralises tool output:
replacing or cutting characters would make different values look alike (a
tab and a space, a zero-width space and U+FFFD), and the person must see
exactly what will be written. The shown text parses back to the exact value.
The prompt says, in server text, that `data |` lines are data and cannot
approve anything.

**Amended 2026-12-24 (#328): a secret the agent chose is shown.** The prompt
used to mask every secret, so it looked the same for the passphrase the owner
asked for and for any other, and "the person must see exactly what will be
written" was not true of the value that matters most. Masking it protected
little: the agent sent that value, so the client already has it. Now every
argument is shown as sent, and so is the `payload` of each create in a
`restore_config` plan, which comes from the backup in the call. A server line
says the agent chose the secrets shown. The cost is that the secret is also on
the screen of whoever answers. The rest of this section applies to what the
controller holds: a resolved target, and every other entry in a restore plan.
The audit log still masks both.

A controller's secrets are masked for the prompt by their own walk, not by the response
redaction, which replaces the whole value under a sensitive key with one
marker. The prompt does the same, with two exceptions: a list under a
sensitive key keeps its length (one marker per entry), and a known reference
at its expected path stays visible. There is one such path today:
`networkconf_id` inside each `private_preshared_keys` entry, the network a
client using that key lands on. An entry with any key other than `password`
and `networkconf_id` is masked whole, since an unknown key may be the secret,
and a `networkconf_id` that is not a string is masked. Everything else under
a sensitive key is masked, booleans included, and no key under it is shown.
So a live record shows how many private pre-shared keys there are and which
network each grants, and never a password. A new path is added only with a
reason of the same kind. The audit and response redaction is unchanged.

**Amended 2026-12-29: arguments the agent left out are named.** The prompt
listed only what the agent sent, so a `create_port_forward` without `src` said
nothing about being open to every address. One server line now gives each
argument left out with the tool's own default. The ones with no value (an empty
default, or the `0` or `-1` a tool uses for "not supplied") are named apart. For
a match field of `create_firewall_rule` or `create_firewall_policy` the prompt
says the rule has no limit on it. For every other argument it says that the tool
picks a default or leaves it out. Preview tools do not need the lines: their
prompt shows the resolved change.

The person must see the whole change, so nothing is cut. A long value wraps
across further `data |` lines that repeat its label (never inside an escape).
A change that cannot be shown whole is refused, never asked about in part:
more than 32 values in one block (the widest high or critical tool,
`create_firewall_rule`, has 19 parameters, and a test pins the cap at or above
the widest), a label over 96 characters, or a prompt over 24,000 characters.
A value the prompt cannot render at all (an integer past Python's 4300 digit
limit, nesting deep enough to exhaust the stack) is refused the same way. A
call with a value no audit record can hold never gets here: it is refused
before every gate (ADR 0011). The one exception
is `restore_config`'s `backup_json`, a whole backup: the prompt gives its size and a SHA-256 prefix on a server line and
shows, whole, the plan the preview built from it, which is exactly what runs
on approval. The controller line names the controller the call resolves to,
through the registry the tool uses; when the agent named it by the `default`
alias, a second line says so. A hostile SSID or an argument reading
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

**Record the approval as a key in the executed call's `args`** (for example
`approval`). Rejected: replay passes `args` back to the tool, and FastMCP
refuses an unknown argument, so every approved call would become unreplayable.

The approval was at first logged only on `mcp_unifi.approval` at INFO. That
left the hash-chained audit log unable to show that a person approved a
change: the application log rotates and nothing chains it. The executed
call's record now carries `approved_by: "elicitation"`, a field on the record
itself beside `denied_by`, so replay never passes it back to a tool. It is set
only on the run the gate was told yes for, by a mark the gate holds around
that run and `@audited` reads as the call starts. It is `null` on everything
nobody was asked about, and on every call in `token` mode, where the
handshake is the agent's own. `jq 'select(.approved_by)'` lists the approved
changes. Without that field, a high or critical record with no `denied_by`
in `elicit` mode is one of four things, and only the last is an approved
change: a dry run (`dry_run` true in
`args`, or left at a default of true), which nobody is asked about; a preview
record (`preview: true` in `result`, which in this mode carries
`approval: "elicitation"` in place of `confirm_with`), written before the
question; a call whose result carries an error, such as `delete_vlan` on an id
that does not exist, where the preview body returned the error envelope before
anything was queued, nobody was asked and nothing changed (the record reads
`success: false` from 0.36.0, `success: true` before); or a change that ran after the person approved
it, which for a preview tool is filed under `confirm_destructive_action` with
the preview's `operation_id`. Only that last kind carries `approved_by`.

**Default to `token` and make elicitation opt in.** Rejected: that leaves the
ceremony as the default, which is the problem ADR 0004 recorded. Clients
without elicitation break, loudly, with an error that names the setting.
**Adopted anyway by the 2026-12-05 amendment** (see Status): the owner chose
not to change behaviour for existing clients in 0.34.0.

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
- **A change too big to show is refused.** A `restore_config` plan over
  24,000 characters cannot be approved by elicitation at all. The refusal says
  what does work: make some of the plan's changes with their own tools, which
  leaves a shorter plan, or have the operator use `MCP_UNIFI_APPROVAL=token` for
  that run. A better way out is a follow-up.
- **Updates outside the preview set cost one read before the question**
  (amended 2027-01-01, #292). A tool such as `update_vlan` gets only an id, so
  the gate reads the record and shows its name and a few more fields
  (`src/mcp_unifi/approval_targets.py`). A field over 120 characters is cut and
  marked; the id is always whole. When the record is not found or the
  controller does not answer within 10 seconds, the question is still asked and
  says so. Tools that name a client or a device by MAC address still show only
  the address.
- **A yes covers the record that was shown.** `update_firewall_policy` also takes
  a name, and a name can move to another policy while the question is open. The
  gate keeps the id it showed and hands it to the approved run, on the retry of
  2026-07-28 too, and the tool refuses when the name no longer resolves to that
  id. A name that does not resolve to one policy is refused before anyone is
  asked, because there is no id to hold the run to.
  A site whose setup rules the tool out (legacy firewall rules, or
  `write_api=private`) is refused there too, with the tool's own reason.
- **The executed record of a delete is filed under
  `confirm_destructive_action`**, not the tool the agent called; the shared
  `operation_id` ties it to the `delete_*` preview record.
- **The schema check is a mirror.** It validates with a copy of the
  signature FastMCP validates with. A test compares its parameters and
  required set with every gated tool's advertised schema; where the two ever
  disagree the check fails closed (a call it rejects is refused with the
  schema error and never runs).
- **Approvals are in memory.** A restart drops every pending question; the
  person is asked again.

## What was and was not verified

Verified in this repository's tests (`tests/test_approval.py`), with
FastMCP's in-memory client standing in for the person: accept, decline,
cancel, no capability, malformed answers, elicitation error, timeout, argument
and target swaps on the retry (refused by the SDK seal end to end, and by the
gate's own binding when driven below the seal), expired and replayed state,
dry runs and low and medium tools not gated (and `dry_run` values `"true"`,
`"false"`, `0` and `1` still asked about), read-only and scope refusing before
anyone is asked, `confirm_destructive_action` refused, a hostile SSID and
hostile arguments kept on data lines, long values shown whole, every argument
of an 18 argument call shown, a change too big to show refused unasked, the
resolved controller named, an unresolvable controller refused, schema-invalid
calls refused with the ordinary schema error and no question, an unknown tool
name given the ordinary unknown tool error, and an abandoned question recorded
once (by timer, by the next call, or by its own late retry) under the
preview's `operation_id`, a later retry filed under the same operation, a
recorder cancelled natively mid-batch that loses no record, an audit sink that
never returns blocking no tool call, a late retry in the recording window
giving one record, one timer however many questions wait, a ticket that holds
no copy of a large backup, values shown losslessly (a tab and a space, a
zero-width space and U+FFFD, the Hangul fillers and the variation selectors,
all distinct), every shape of secret a reviewer tried masked while the keys'
networks stay visible, a value too deep or too long to render refused with
one record, and a depth 100 change keeping its arguments on record. Both
eras run end to end.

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
