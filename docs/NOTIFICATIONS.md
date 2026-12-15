# Tell a person that attention is needed

NQ includes experimental bounded Slack/Discord webhook delivery adapters, a
PagerDuty Events API v2 adapter ([below](#pagerduty-events-api-v2)) and a local
operator-inbox file adapter.
Deterministic transports and the real Nightshift-to-NQ replay interface have been
exercised locally. Local-inbox source `1ef98c9c9934ea9dac481d3dcdc42fb7dd2bd073`
passed 107 application tests, reusing 195 unchanged core tests. A four-component
disposable run performed actual Monitor acquisition, NQ admission, Pulse support
checks and Nightshift replay, then retained one local file; duplicate submission
returned the same delivery identity without a second write. The caller example
is in the [Monitor/Pulse source distribution](https://github.com/unpingable/constellation-nightshift/tree/main/integrations/monitor-predicate-support).
This does not qualify a recurring deployment or human acknowledgment.

Live destination delivery has been verified by hand-run operator-assertion
intents, each with a person confirming receipt:

- Slack on 2026-10-01, on a disposable VM and on the Linode observation host.
  Records: Cartography `audit/2026-10-01-observation-profile-vm-result.md` and
  `audit/2026-10-01-linode-observation-profile-live.md`.
- Discord on 2026-10-02, on the qualification host with the released 0.2.0 binary.
- PagerDuty on 2026-10-02, against a non-production service: trigger, repeated
  trigger on one dedup key, resolve.

The Discord and PagerDuty runs are recorded in Cartography
`audit/2026-10-02-notification-sinks-live.md`. No component
emits intents on its own, and acknowledgment is not implemented. Do not
describe the adapters or retained outbox as a completed notification
migration.

For retained saved checks, the separate [saved-check attention adapter](SAVED_CHECK_ATTENTION.md)
replays Nightshift's task-specific decision before delivery. An actual local
Monitor/NQ/Nightshift example exercised that path, maintenance annotations,
exact duplicate custody and changed-receipt refusal. It does not substitute a
Pulse project-predicate receipt or require Pulse for this particular use case.

Detection, attention and delivery are separate. A diagnostic supplies evidence;
Nightshift/operator policy decides what warrants attention; this adapter attempts
delivery and retains factual state. Human acknowledgment is not implemented.
No notification, acknowledgment or maintenance declaration grants execution authority.

## Sinks are not interchangeable

Notification sinks are not semantically interchangeable.

PagerDuty is an interruption channel. Page eligibility is an evaluator decision and must be explicitly expressed in the notification intent. The PagerDuty transport refuses non-page intents.

A PagerDuty event being accepted/enqueued does not establish that a human received, acknowledged, understood, or acted on it.

Every intent carries a closed `response_class`: `informational`, `attention`
or `page`. The evaluator (Nightshift, operator policy or a site script)
assigns it. NQ never derives it from `severity`, `action`, the condition or
the rule. On a PagerDuty route, an intent whose `response_class` is not `page`,
or is absent, is retained with the refusal reason `response_class_not_page`
before any routing-key resolution or network call. The check runs before
Nightshift replay, so a non-page intent always yields this retained refusal,
even when the enrolled verifier would refuse its receipt. That applies to
`resolve` as well: the resolve of a page is page-class. A page trigger
followed by a non-page resolve leaves the PagerDuty alert open: the resolve is
refused and nothing is sent, so the alert stays open until a resolve with
`response_class: page` is accepted. The refusal is counted under
`refused`, is an unresolved failure in `nq status export`, and appears in
`notification inspect` under `pagerduty.last_event.detail.reason`. A
`response_class` value outside the closed set is a malformed intent and is
refused as a command error, with no retained record.

Slack, Discord and local-inbox v1 routes take any class permitted by the installed
policy, including `page`. Condition-bearing v2 intents on every handler require
an explicit `page` class and the exact condition grant. Without a policy, v1 notice classes keep flowing. The
class is optional there and defaults to `attention`; the message starts with
it, for example `[page] Attention required: ...` or, in a local-inbox
message summary, `[attention] check storage`.

## Configure and inspect

Page escalation authorization requires an operator-installed, digest-pinned
[`nq.escalation_policy.v1` document](ESCALATION-POLICY.md). Without a configured
document, pages retain an `escalation_policy_missing` refusal and notices
continue through the routes configuration. The [example policy](ESCALATION-POLICY.md)
is packaged as documentation and is never loaded automatically.
`nq --config FILE --json notification policy` shows the installed document and
digest, or the missing-policy diagnostic, without opening the database or
resolving credentials.

Add a route to an explicit NQ configuration whose database, socket, admissions
and helper-runtime paths are all selected by the operator:

```toml
[[notification_routes]]
reference = "operations"
transport = "slack" # or "discord"
endpoint_secret_locator = "NQ_OPERATIONS_WEBHOOK_URL"
timeout_ms = 10000
max_response_bytes = 32768
```

For a local operator inbox, no secret or network route is used. The directory
must already be an absolute, canonical, operator-owned directory satisfying
NQ's protected runtime-root checks (including exact mode `0711` and no
write-granting POSIX ACL).

```toml
[[notification_routes]]
reference = "local-operations"
transport = "local_file"
local_inbox_directory = "/absolute/operator-owned/nq-inbox"
timeout_ms = 10000
max_response_bytes = 32768
```

The locator names an environment variable, not a secret value. Provision it
locally without committing or printing the webhook URL. HTTPS is required;
redirects are disabled. Response bodies are not consumed or logged; the
`max_response_bytes` setting does not establish a separate header/body transfer
budget. One request is attempted, with no automatic retry or fallback.

```sh
nq --config ./nq.toml config check
nq --config ./nq.toml notification submit --intent ./intent.json --route operations
nq --config ./nq.toml notification inspect --notification-id ID
```

An explicitly prepared local intent uses the configured logical destination
identity, then writes one bounded JSON message only through the local command:

```sh
nq --config ./nq.toml notification deliver-local \
  --intent ./intent.json --route local-operations
```

The canonical intent must use `destination_identity` exactly
`local-inbox:local-operations`. It can use `attention_kind:
operator_assertion` with no receipt bundle, or `attention_kind:
nightshift_receipt` with the exact replay material described below. Neither kind
establishes that a person read the resulting file.

The message contains what happened, the inspection reference, and a hashed
directory binding; it does not contain the raw local path, credentials, the
full receipt bundle, or an acknowledgment. A created and synced file establishes
only that local delivery artifact. It does not establish that a person saw it,
that attention was acted on, or that the underlying work succeeded.

Without `--enable-network`, submission retains a refusal without contacting or
resolving the endpoint. It is not a dry run that can later be promoted: repeating
that same event/destination returns its existing record. Any real message needs
explicit operator authorization and a deliberately prepared delivery identity;
never invent new event IDs to bypass an uncertain previous attempt. For a definite
PagerDuty failure or refusal see [Retry by resubmission](#retry-by-resubmission).

The v1 intent is exact canonical JSON, at most 32 KiB, with schema
`nq.notification_delivery_intent.v1`. It binds attention kind, event, transition,
policy ID/digest, route reference, destination label, summary and inspection link,
and optionally `response_class` (absent means `attention`).
Keep the summary minimal: what happened, what needs attention and where to inspect.
Do not include credentials, prompts, personal data or private evidence bundles in
message text. NQ cannot determine whether operator-authored prose contains secrets.

## Use a Nightshift decision

A `nightshift_receipt` intent requires an exact replay bundle and route enrollment:
absolute executable path, `sha256:` digest, store locator, approved policy digest
and execution account under `nightshift_attention_replay`. NQ invokes the
[bounded stdin replay interface](https://github.com/unpingable/constellation-nightshift/blob/main/runtime/docs/ATTENTION-REPLAY-STDIN.md)
before creating delivery custody or contacting a destination. Older runtimes
without `--bundle-stdin` refuse; there is no fallback.

The nested receipt must say `ATTENTION_REQUIRED`; its policy and receipt digests
must match the intent and configured approval. The event and transition IDs must
both equal the exact receipt digest. The executable is descriptor/digest checked,
with bounded runtime/output and configured local execution identity. Production
builds retain NQ's separate-account requirements; same-account debug qualification
is not a production identity-isolation claim.

`operator_assertion` is a separate explicit attention kind, not a manufactured
Nightshift receipt. Failed or uncertain work should only notify when its owner
or explicit operator policy produces an applicable attention intent. Raw findings
do not automatically send messages. Replay establishes receipt consistency, not
current conditions, upstream evidence legitimacy or successful underlying work.

## Delivery outcomes and recovery

| State | Interpretation and next step |
|---|---|
|refused|No HTTPS request was dispatched by this occurrence. Inspect configuration and retained state.|
|pending|No delivery attempt has been claimed. The record remains pending; inspect the owner and inputs before taking another action.|
|accepted|For HTTPS, an HTTP 2xx response was received. For `local_file`, exclusive file creation, file sync, and parent-directory sync completed. Neither establishes human receipt.|
|failed|For HTTPS, a non-success HTTP status was received. For `local_file`, exclusive creation failed before a file was created. Neither result proves the destination made no record outside the retained custody boundary.|
|unknown|Transport/result uncertainty, including a claimed attempt without terminal state. Reconcile before any further action.|

Exact duplicate event/destination submissions converge on one retained record;
changed intent or rendered content refuses. The destination identity is an
operator label used for deduplication, not independently verified channel
provenance. Inspection exposes state and event count, not raw endpoint secrets
or all internal failure detail. Keep the NQ database and its verified backups.

For `local_file`, NQ retains a descriptor-bound directory identity and uses a
generated notification filename with exclusive creation, mode `0600`, file
sync, and parent-directory sync. An exact duplicate reopens custody without a
second file write. If an error occurs after creation begins, delivery is recorded
as `unknown`; NQ does not overwrite the file, retry automatically, or infer a
human acknowledgment. A failed pre-creation open is distinct from an uncertain
post-creation write. Before custody, NQ refuses a rendered local message larger
than 4 KiB; this is a deterministic input-limit refusal, not a failed or unknown
delivery attempt.

`timeout_ms` and `max_response_bytes` bound HTTPS routes only; they are not a
hard local-filesystem write or sync deadline. Use bounded caller supervision for
the local command. If the process is interrupted after its custody claim, inspect
the retained delivery record before any recovery decision; a claimed or `unknown`
record does not authorize another attempt.

There is no recursive delivery-failure alert, retry daemon, acknowledgment,
automatic resolution or paging escalation. The PagerDuty adapter below sends an
explicit trigger or resolve that a caller submits; it does not decide either.
Delivery failure must remain visible to the operator without generating an
alert storm. Existing inspection and local/operator handoff remain necessary
until consumer binding has been independently verified.

## Failure visibility in status export

`nq status export`, the console and all three HTTP status versions derive
the `notification`/`outbox` component from retained delivery custody each
time it is read, once any delivery record exists. The same projection
applies to `nq query 'SELECT * FROM public_status_snapshot_v1'` when the
outbox falls within the row limit.

Schema 16 updates route counts, the most recent acceptance, dispositions
and open records in the same SQLite transaction as each custody change.
The read uses those totals and an index of open records. It visits pending
and claimed records for age checks, each unsettled unknown and the newest
live failure for each definite retry group. It does no retry matching or
writing. Accepted history adds no work to this projection. Its cost still
depends on the number of routes and open records. Full validation, archive
and inspection can read history. See the [upgrade procedure](OPERATIONS.md#delivery-projection-upgrade).

V1 and the CLI query use `details` for the diagnostic object. V2 and V3
use `detail.value`. The compatibility endpoints still return HTTP 409
when governed results require V3. Direct SQLite readers see only persisted
status events, which can still show the initialization value. Use a
configured NQ reader for delivery health.

Full `nq doctor` reports the V1 component under `notification_outbox`
or null when no delivery records exist. Unresolved delivery makes its
aggregate `healthy` false and its exit status nonzero.
`doctor --admissions-only` checks admission bindings independently.

The detail is grouped by route. For each route it gives counts of `pending`
(retained, never claimed), `claimed_without_outcome` (in flight, or
interrupted), `refused`, `failed`, `unknown` and `accepted` records, the time
of the newest acceptance, and the unresolved failures.

Only definite failures and countable refusals coalesce. They stay live
until a later attempt records acceptance of the same intent or the
operator settles the failed records with evidence.
NQ matches retries in delivery event order. The canonical retained intent
must match apart from the new `stable_event_id`. This preserves the route,
destination, transition, response class and content, including the local
directory binding and any v2 action and condition. An accepted notice cannot
clear a refused Page. Even on the same v2 condition, an accepted resolve
cannot clear a failed trigger. An exact repeat using the original event ID
only reads the terminal result.

Repeated definite failures of the same intent count once, with the newest
unsettled failure shown. Settlement covers only the selected notification
IDs. If several attempts failed, reconcile each of them or a previous
failure may still be live. Use `notification inspect` for the full history.
Installing a policy alone cannot settle an earlier `escalation_policy_missing`
refusal.

Every overdue intent, stale claim and unsettled `unknown` counts independently
by notification ID. A later acceptance cannot settle any of them. Even for
identical intent content, two unknowns count twice, and an unknown plus
a failure count twice. A matching acceptance clears the definite failure
only. The unknown still degrades delivery until its own evidence-backed
disposition.

A missing or malformed routing key and `response_class_not_page` count.
The exceptions are the deliberate `network_dispatch_not_explicitly_enabled`
and the saved-check refusals `saved_check_attention_event_not_current` and
`saved_check_attention_event_time_invalid`. Those two refuse an owner decision
that was stale or malformed when it reached NQ. They say nothing about whether
the route can deliver, so they do not degrade it. They stay in the `refused`
count and in `inspect`. Each listed failure shows its id, outcome, time,
v2 condition (`site:component:rule[:target_class]`) when present and only
the closed fields `reason`, `http_status` and `retry_class`. At most ten are
listed per route, newest first. The count is exact. The optional route
`settlements` object counts administrative dispositions. The original
`refused`, `failed` or `unknown` event remains counted. Settlement neither
creates an acceptance nor clears an unrelated failure for the same condition.

An intent awaiting its first event is in flight for up to 120 seconds by
default. Set top-level `notification_claim_timeout_seconds` to 1–65535
seconds to match a few evaluator passes. Older intents remain pending
and count as `unclaimed_overdue` with reason `intent_unclaimed`.
Claims have a separate 120-second grace period. A stale claim counts
as unknown with reason `claim_stale`. Invalid or future custody times
also fail the age check. Terminal unknowns degrade immediately.

In `nq status export` and `GET /v3/status`, select the component with
`kind=notification` and `id=outbox` in the store that handles delivery.
Any unresolved failure gives `state=degraded` and
`code=delivery_failure_unresolved`. Read `detail.value.unresolved_failure_count`
for the total and `detail.value.claim_timeout_seconds` for the intent deadline.
With no unresolved failures, recent work gives `healthy/delivery_in_flight`,
otherwise `healthy/delivery_custody_current`. Empty stores keep their
initialization row. These fields describe local custody only.

## PagerDuty Events API v2

The `pagerduty` transport sends one Events API v2 event per record to the fixed
endpoint `https://events.pagerduty.com/v2/enqueue`. It uses the Events API only:
no REST API token, acknowledgment, incident query or escalation management, so
it works on a PagerDuty Free plan with an Events API v2 service integration.
Live delivery was verified on 2026-10-02 against a non-production service
(trigger, repeated trigger on one dedup key, resolve, with receipt confirmed in
PagerDuty; Cartography `audit/2026-10-02-notification-sinks-live.md`). The adapter's own tests use a loopback server.

```toml
[[notification_routes]]
reference = "pagerduty-ops"
transport = "pagerduty"
routing_key_env = "NQ_PAGERDUTY_OPS_ROUTING_KEY"
timeout_ms = 10000
max_response_bytes = 4096
```

`routing_key_env` names an environment variable ending in `_ROUTING_KEY`. Its
value must be the 32-hexadecimal-character integration key. NQ reads it only
after custody is retained and `--enable-network` is given. A missing value is
retained as the refusal `routing_key_unavailable` and a malformed one as
`routing_key_malformed`. The key is added to the request bytes only. It is not
in the retained payload (the field is absent, not masked), the content digest,
event details, inspection, status export or any error text, and destination
text is masked if it echoes it. `endpoint_secret_locator` is refused on this
transport; the endpoint cannot be redirected by configuration. See
[`PAGERDUTY_RUNBOOK.md`](PAGERDUTY_RUNBOOK.md) for provisioning.

### Condition-bearing intent v2

All four configured handlers accept `nq.notification_delivery_intent.v2`.
PagerDuty requires v2; other handlers also retain their existing v1 support.
A v2 intent has every v1 field (the summary
may be up to 1024 bytes) and, with the same closed field set:

| field | contract |
|---|---|
| `response_class` | required in effect: must be `page`, or the record is retained as the refusal `response_class_not_page` (see [above](#sinks-are-not-interchangeable)) |
| `action` | `trigger` or `resolve` |
| `condition.site` | bounded site or installation id, 1..=64 of `[a-z0-9._-]` |
| `condition.component` | permitted by the effective escalation policy for this anchor; example: `nq`, `host_posture`, `nightshift`, `docket`, `ag`, `service` |
| `condition.rule` | an anchor in the effective escalation policy; the example is mapped in [`PAGERDUTY_ALERT_MAP.md`](PAGERDUTY_ALERT_MAP.md) |
| `condition.target_class` | optional, 1..=48 of `[a-z0-9._-]` |
| `severity` | `critical`, `error`, `warning` or `info` |
| `runbook_url` | optional `https://` URL, at most 1024 bytes |
| `details` | optional JSON object, at most 4 KiB canonical; key `constellation` is reserved and credential-like key names are refused |

`destination_identity` must match the configured handler and route exactly:
`pagerduty:ROUTE`, `slack:ROUTE`, `discord:ROUTE` or `local-inbox:ROUTE`.
Use `deliver-local` for local_file and `submit` for HTTPS handlers. All v2 paths
check the exact installed policy's rule/component/class/route grant before replay
or delivery effects. The full `notification policy --check-registry` check can
therefore accept a fully authorized local or HTTPS Page route without requiring
a PagerDuty route. No check manufactures a policy grant.

A v2 local file has schema `nq.local-inbox-message/v2` and explicitly carries
`condition`, `action` and `response_class` alongside the existing summary,
inspection and directory-binding fields. The 4096-byte rendered-message ceiling,
descriptor-bound create/write/sync and duplicate/unknown semantics still apply.
V1 local messages retain their exact v1 schema and fields. Slack and Discord keep
their provider-specific JSON shape; their v2 text names the stable condition and
TRIGGER/RESOLVE action rather than relying on caller-authored prose for identity.
The submitted canonical intent remains in custody in every case.

NQ limits the entire rendered Discord `content` to **2000 UTF-16 code units**,
including the condition/action prefix, summary and inspection reference. Above
that limit it returns the named command refusal
`discord_content_exceeds_2000_utf16_units` before delivery custody or credential
resolution; no one-attempt delivery is consumed. NQ never truncates the text,
strips the condition or downgrades the intent. Shorten the authored summary or
inspection reference before submitting again. Discord's
[Execute Webhook contract](https://docs.discord.com/developers/resources/webhook#execute-webhook)
states a 2000-character maximum without specifying its Unicode counting rule.
NQ's UTF-16-unit ceiling is a conservative local limit, not a claim about exact
provider accounting: a supplementary Unicode character counts as two units.
The limit counts decoded text, not UTF-8 bytes or JSON escape bytes.

`notification inspect` retains its existing `pagerduty` fields for PagerDuty
history. Other v2 records expose `condition_delivery` with condition, action,
class and last event; they have no PagerDuty dedup key. `resubmit` remains limited
to PagerDuty records: accepting v2 on another handler does not grant safe retry
semantics to that destination. Missing-policy and non-page v2 refusals create no
local message and resolve no provider obligation. Existing local v1 Page copies
remain a narrower supported path, not evidence of v2 producer integration.

For example, as canonical JSON (compact, sorted keys, no trailing newline):

```json
{"action":"trigger","attention_kind":"operator_assertion","attention_policy_digest":"sha256:<64 hex of your operator policy>","attention_policy_id":"operator-test","condition":{"component":"nq","rule":"nq-no-fresh-acquisition","site":"example-site","target_class":"demo"},"destination_identity":"pagerduty:pagerduty-ops","inspection_reference":"nq notification inspect","response_class":"page","route_reference":"pagerduty-ops","schema":"nq.notification_delivery_intent.v2","severity":"critical","stable_event_id":"test-trigger-1","summary":"TEST: NQ route qualification","transition_id":"test-1"}
```

`severity` is PagerDuty's payload field only. It does not make an intent
page-worthy, and a `critical` intent without `response_class: page` is
refused.

v2 records retained before NQ 0.2.2 have no `response_class`. They are read
as legacy: `notification inspect` and status export read them, and inspect
shows `pagerduty.response_class` as `null`. NQ does not assume they were
pages. Resubmitting one is retained as the refusal `response_class_not_page`;
to page again, submit a fresh intent with `response_class: page`.

A condition names a stable class, never an event. NQ refuses, before any
custody, a condition value that contains `sha256`, 32 or more consecutive
hexadecimal characters, a UUID, a run of 8 or more digits, a `YYYY-MM-DD` date,
or only digits. Like every other intent validation error this is a command
error, not a retained record, so the event identity remains unused. The
detection is pattern-based; it cannot recognize every per-event identity, and
NQ cannot tell whether `details` prose holds a secret.

### Dedup identity

The PagerDuty `dedup_key` is derived, never supplied:

```text
constellation:{site}:{component}:{rule}            (no target_class)
constellation:{site}:{component}:{rule}:{target_class}
```

For example `constellation:example-site:nq:nq-no-fresh-acquisition:demo`. A trigger
sends `event_action`, `dedup_key` and `payload` (`summary`, `source` = site,
`severity`, `component`, `group` = rule, `class` = target class, and
`custom_details` = `details` plus `constellation` {schema, stable event id,
transition id, intent digest, inspection reference}), with the runbook as a
link. A resolve sends only `event_action` and `dedup_key`. The retained payload
is this event without `routing_key`; `notification submit` and
`notification inspect` show the dedup key.

NQ records the v2 intent bytes in the existing intent custody row. That table's
`intent_schema` column admits only the v1 value and names the custody row
format; the submitted schema is the `schema` field inside the retained intent,
as it already is for local-inbox wrappers. No store migration is involved.

### Outcomes

| PagerDuty response | Retained outcome | `reason` / `retry_class` |
|---|---|---|
| HTTP 202 with JSON `status: "success"` | `accepted` | — |
| other 2xx | `unknown` | `success_not_confirmed` / `reconcile_required` |
| 429 | `failed` | `rate_limited` / `retryable` |
| 5xx | `failed` | `server_error` / `retryable` |
| other 4xx | `failed` | `rejected` / `permanent` |
| connection refused or unreachable | `failed` | `connect_failed` / `retryable` |
| timeout or loss after the request may have been sent | `unknown` | `timeout_after_dispatch` or `transport_error_or_response_loss` / `reconcile_required` |

The detail also keeps the HTTP status and, when present, PagerDuty's `status`,
`message` and up to five `errors`, each at most 256 characters with control
characters removed and key-shaped runs masked. A response body is read up to
`max_response_bytes`. `accepted` means PagerDuty accepted the event for
processing (it was enqueued). It does not establish that an incident exists,
that anyone was paged or that anyone read it. A well-formed but wrong or
revoked routing key also receives HTTP 202 `success`: PagerDuty drops the
event silently. The only confirmation is the alert appearing in PagerDuty.

### Retry by resubmission

The one-claim, one-terminal custody of each record is unchanged, and NQ never
retries inside a record. For a matching retry, keep every field except
`stable_event_id` unchanged. To derive a retry from a retained record, run

```sh
nq --config ./nq.toml notification resubmit \
  --notification-id ID --stable-event-id NEW-EVENT-ID --enable-network
```

`resubmit` copies the retained v2 intent with only `stable_event_id` replaced
and submits it to the same route, under the current submission validation, so
a legacy record without `response_class` becomes a retained
`response_class_not_page` refusal. It refuses:

- a record whose outcome is `accepted`;
- a v1 record;
- the record's own event id;
- any record that is not the newest for its condition on its route. The
  error names the later record.

The newest-only rule compares records with the same route reference. Two
routes that point at the same PagerDuty service do not see each other's
records, so configure one route per PagerDuty service. The check is also not
atomic with the submission it precedes. If another submission for the same
condition happens at the same moment, both can proceed; serialize manual
recovery for a condition.

It accepts only `failed` and `refused` records that are the
newest for their condition and have no administrative settlement.

The newest-only rule matters because PagerDuty matches a dedup key only
against an open alert. Resending an older trigger after a later resolve was
accepted would open a new alert for a cleared condition. Resending an older
resolve after a later trigger would close the newer alert. When the newest
record is resubmitted, it carries the same dedup key, so PagerDuty updates the
alert that record was about instead of opening a second one. A later
`resolve` for the same condition resolves exactly that alert. The original
record keeps its outcome.

A resolve resolves only the exact dedup key. A resolve that omits a
`target_class` the trigger had (or adds one) gets `accepted` and closes
nothing.

A Nightshift-receipt intent binds its event id to the receipt digest, so its
resubmission fails replay; mint a new owner decision instead.

### Restart

Inspect custody before recovery. For an unclaimed, still relevant intent
(`pending`, zero events), repeat the exact original submission with the
intended dispatch options. This rechecks authorization, replay, binding,
content and freshness. It reuses the retained ID and must win the unique
first event before dispatch. Serialize recovery for the same condition.
If the work has been superseded, settle it offline instead.

After a claim, an exact repeat only reads custody. Never blindly retry
an unknown dispatch. Reconcile it against independent evidence. A shared
deduplication key does not guarantee that an alert is still open.

## Settle stranded notification custody before rollover

Use `nq admin settle-notification` with all store writers stopped and before
creating a rollover fence. The command takes the daemon ownership lock,
excludes settlement-aware dispatch and saved-check evaluation between their
claim and outcome, and uses a guarded write transaction. Reconcile with retained provider or destination
evidence first. A closed incident does not establish delivery, and a durable
claim by itself does not establish that a request left the sender.

| CLI disposition | Required retained state | Meaning |
|---|---|---|
| `never-dispatched` | Pending or refused before claim | The retained notification was never sent. |
| `verified-delivered` | Claim only or terminal unknown | The operator cites affirmative delivery evidence. |
| `verified-failed` | Claim only, unknown, failed or refused | The operator cites evidence of failure. |
| `ambiguous-dispatch` | Claim only or terminal unknown | Evidence shows dispatch, with an uncertain result. |
| `indeterminate-evidence-absent` | Claim only or terminal unknown | The operator cites the exhausted evidence search. |
| `superseded` | Pending, claim only, unknown, failed or refused | The operator cites why the notification is obsolete. |

```sh
nq --config "$SOURCE_CONFIG" admin settle-notification \
  --notification-id "$ID" --disposition indeterminate-evidence-absent \
  --actor "$OPERATOR" --occurred-at "$SETTLED_AT" \
  --reason "$REASON" --evidence-reference "$EVIDENCE_REFERENCE" \
  --dry-run --receipt "$PREVIEW"
```

Review the preview. Use identical inputs without `--dry-run` and a fresh
`--receipt` path to apply. Repeat `--notification-id` for an atomic batch
with the same disposition and provenance. `--evidence-digest sha256:<hex>`
can pin the referenced evidence. The command prints and writes a JSON receipt
with exact rows, prior settlements and before/after digests over the selected
history. On dry-run the after digest is projected. A refused operation with a
writable receipt path records the refusal and leaves unproven digests null.
If the commit result is unconfirmed, replay the exact inputs with a fresh
receipt path. An exact retry appends nothing. A changed settlement for a
closed record refuses the whole batch.

Pending settlement appends a first `refused` event. Claim-only settlement
appends a terminal `unknown` event with versioned administrative detail
bound to the immutable intent and the exact claim. `notification inspect`
and `rollover-inspect` expose the disposition separately from that event
outcome. A verified-delivered disposition records the cited operator
finding. The dispatcher-observed `accepted` count remains independent.
Settlement performs no delivery, and the settled intent is ineligible for
resubmission.

For a terminal `refused`, `failed` or `unknown` outcome, use the same
command with a disposition supported by the evidence. Supply the operator,
time, reason and a nonblank evidence reference even if the search was
exhausted. After confirming a Page was refused before dispatch, for example,
use `never-dispatched` with a reference to the retained refusal and
reconciliation record.
A claim rules out `never-dispatched`. A definite refusal or failure rules
out `verified-delivered` and uncertainty dispositions. Accepted records
cannot be settled.

The original delivery events remain byte-for-byte unchanged.
In the same guarded transaction, NQ appends two non-run `notification/outbox`
status events. The first binds the disposition and provenance to digests of
the intent, any claim and the terminal outcome. The second carries only a
digest of the disposition so the current status view excludes operator free text.
Keep the receipt with the cited evidence. Neither status event establishes
provider acceptance or human receipt.

A validated settlement releases that occurrence's retention hold and
rollover refusal. Pending, claimed-only and terminal unknown occurrences
without a settlement still block rollover. Use the disposition-aware binary
for inspection, retention, backup, archive verification and rollover.
The delivery projection requires schema 16 and store validation `rules.8`.
Preserve the verified pre-upgrade backup and the executable that reads it.
