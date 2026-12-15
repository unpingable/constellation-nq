# Declared escalation policy

NQ separates condition identity, escalation authorization and delivery. An
operator can add a rule or change an anchor's allowed
response classes, by installing policy bytes and their approval pin. No provider
adapter change is needed. This implements the bounded source repair for
constellation-nq #30 and cartography #95; it does not establish deployment.

## Scope of this repair

The declared policy removes the provider adapter's compiled anchor list as the
source of authorization. Every configured handler (`slack`, `discord`,
`local_file`, `pagerduty`) accepts the same strict condition-bearing v2 page
intent and checks its rule, component, class and route before effects. V1
messages retain route and class checks without acquiring a condition from prose.
This is support in NQ; an evaluator that still emits v1 copies has not established
condition-bound delivery merely by installing this binary.

## Document and approval

`nq.escalation_policy.v1` is a strict JSON document with `schema`, `anchors` and
`routes`. Each anchor declares `rule`, `components` and `response_classes`.
Each route declares `reference`, `anchors`, `response_classes` and `handler`.
Lists are explicit, nonempty and unique, except that an estate with no routes
can have an empty routes list. There are no wildcards, inherited permissions or
implicit promotion to page. Components and anchors are stable bounded tokens.
Schema markers and enum values must be strings. Response classes are the closed
enum `informational`, `attention`, `page`.

Handlers are a closed tagged enum. `slack` and `discord` declare `timeout_ms`
and `max_response_bytes`; `pagerduty` additionally declares `max_details_bytes`;
`local_file` declares `max_message_bytes`. A route's kind must match its NQ
route configuration. Configured network bounds must fit the policy ceilings.
Timeout ceilings are 100..60000 ms, response ceilings 1..32768 bytes, PagerDuty
details 1..4096 bytes, and local messages 1..4096 bytes. Slack/Discord response
bodies remain unread: their response ceiling preserves the existing setting,
not a new transfer-budget guarantee. Local bounds do not impose a sync deadline.
Unknown fields, schemas and enum variants refuse. The document is at most
128 KiB, with at most 256 anchors, 64 routes and 32 components per anchor.
Every route names existing anchors and exactly one configured route; configured
routes missing from an installed document also refuse.

For example, this fragment authorizes the new page on one route. A complete
document must also declare every other configured route and the anchors it
uses. Start from the packaged example or an installed policy export.

```json
{
  "schema": "nq.escalation_policy.v1",
  "anchors": [{"rule": "remediation-journal-critical", "components": ["service"], "response_classes": ["page"]}],
  "routes": [{"reference": "pagerduty-ops", "anchors": ["remediation-journal-critical"], "response_classes": ["page"], "handler": {"kind": "pagerduty", "timeout_ms": 10000, "max_response_bytes": 4096, "max_details_bytes": 4096}}]
}
```

Each deployed instance pins its own document. Shared source documents are
allowed, but each instance has its own configuration and estate pin, and its
document must cover exactly its configured routes. The operator-installed
configuration is authoritative for permitted identities and classes; there is
no compiled identity ceiling or fallback. Compiled code enforces schema,
bounds, protocol invariants and authorization checks.

The package ships a 26-anchor example at
`/usr/share/doc/nq-ng/examples/escalation-policy.example.json` (source:
`examples/escalation-policy.example.json`). It is never loaded automatically.
The example declares production routes `operations`, `operations-discord` and
`pagerduty-ops`; review its grants and adapt route references, handler bounds
and route membership to the selected instance before installing it. It grants
`remediation-journal-critical` for the `service` component. It retains
the historical example grants and adds Monitor v9's missing attention-only
anchors. Check the selected instance against the full producer registry.

### Local notice inbox

For an instance with only the legacy `site-notice-inbox` route, the
[source example](../examples/escalation-policy.local-inbox.json) declares
one `local_file` handler, attention and Page classes, and the exact Monitor
v9 anchor set. Its route names the seven Page anchors. V1 copies carry no
condition, so the route and class grant applies to **all** v1 Pages on
that route. Only v2 can enforce an individual anchor. A local file establishes
neither external delivery nor human receipt.

For a direct NQ configuration, pin the reviewed file as described below
and define the matching route using the existing inbox directory.

```toml
[[notification_routes]]
reference = "site-notice-inbox"
transport = "local_file"
local_inbox_directory = "/var/lib/constellation-attention/inbox"
```

When Cartography renders both NQ instances, select the reviewed controller
file with `source` and its exact `sha256` in each of the
`[escalation_policy.main]` and `[escalation_policy.ops]` tables of `site.toml`.
Share a file only when both instances have the same route set and grants.
A separate Page route requires its own entry. With this single route, use
`--route site-notice-inbox` in the registry check below.

### Install and verify

Install the reviewed regular JSON file beside the operator-owned routes
configuration, readable by the NQ account and writable only by the operator:

```sh
sudo install -o root -g nq -m 0640 escalation-policy.reviewed.json /etc/nq/escalation-policy.json
sudo sha256sum /etc/nq/escalation-policy.json
```

For unchanged production routes, the reviewed file may be a copy of the
packaged example. Add this top-level table to that instance's configuration,
replacing the placeholder with `sha256:` followed by the exact hash above:

```toml
[escalation_policy]
path = "/etc/nq/escalation-policy.json"
sha256 = "sha256:<64 lowercase hex characters>"
```

Pin the same digest in that instance's estate entry, then verify before an
explicit restart:

```sh
sudo -u nq nq --config /etc/nq/nq.toml config check
sudo -u nq nq --config /etc/nq/nq.toml --json notification policy
sudo -u nq nq --config /etc/nq/nq.toml notification policy --check-registry registry.json --route pagerduty-ops
```

The pin is SHA-256 of the exact file bytes, including whitespace and any final
newline. It is outside the document; a document cannot approve itself. NQ reads
one bounded regular-file descriptor, hashes those bytes, validates them and
uses the resulting in-memory snapshot. Symlinks, FIFOs and devices refuse.
The pin binds content, not its author. Protecting the operator configuration
and reviewing its changes remain the authorization boundary.

NQ enforces policy in default `config check/diff/apply`, effective-policy inspection,
and each notification admission (submit, resubmit and deliver-local), before
delivery effects. A configured missing, malformed, oversized, mismatched or
unsupported document refuses those operations. It never falls back on error:
that could restore permissions intentionally removed by a newer policy.
The explicit `config check --observation-only` service preflight checks ordinary
configuration shape and compiled observation profiles without checking installed
notification policy. Its JSON marks that scope and
`notification_policy_checked: false`, with no blanket `valid: true` claim.
It grants no delivery authority. Strict default checks and notification boundaries
remain separate from observation startup.
Daemon startup (including `--once`) validates and logs the result without
stopping observation. Doctor reports an `escalation_policy` finding without
failing solely because of that finding; its `healthy` result describes its
existing observation diagnostics. Initialization also reports policy status
without failing solely for a missing or invalid policy. Watcher inspection does
not load the policy. Policy path and digest validation belong to the notification
boundary too. The containing TOML must still have a valid configuration shape.
Historical notification inspection remains independent of current policy.

With no `escalation_policy` table, there is no policy document or digest.
Page intents receive a retained `escalation_policy_missing` refusal before
Nightshift replay, credential access or dispatch. The refusal uses the existing
one-attempt retention and redaction path; retaining its intent, payload and
refusal evidence does not admit it for delivery. Notice-class v1 intents
continue through the existing routes configuration, including Slack, Discord
and local inboxes. No code path can authorize a page from compiled identities.
`nqd`, `doctor` and `init` continue and report the missing document.
`config check` and `notification policy --check-registry` fail explicitly with
"missing escalation policy document". A still-pinned file that disappears is
an invalid installed policy and refuses notification admission, as before.

## Delivery boundary and inspection

`nq --config FILE --json notification policy` reports the installed document
and its digest, or `source: missing` with the missing-policy diagnostic and no
document or digest. It requires no database, secret resolution or network
access. The installed digest is SHA-256 of the document's exact file bytes.
The separate configuration digest covers the document binding and routes.

Authorization precedes provider dispatch. V2 conditions must name an authorized
anchor/component, an allowed anchor class and a route explicitly carrying that
anchor and class. Policy denials are command errors before custody, as unknown
anchors were previously. PagerDuty's non-page or absent-class check remains the
retained `response_class_not_page` refusal before replay, keys or network; a
policy cannot weaken it. Severity never grants paging permission. Nightshift
replay, explicit network enablement, routing-key redaction, retained provider
failures and one-attempt custody remain in force.

Existing v1 messages have no condition and keep their operator/Nightshift
authorization; an installed policy gates their route and class only. With no
policy, notices continue through the routes configuration; page authorization
requires an installed document. NQ does not infer an anchor from prose or a
policy ID. V2 uses the same strict condition/action fields across the configured
handlers. NQ selects the actual handler's projection: PagerDuty Events API,
Slack/Discord text, or a versioned local message. A future handler must join the same
validated route/class/condition authorization path before rendering, key access
or I/O, declare its closed kind and bounded fields, and retain its own failure
semantics. There is no dynamic plugin loader or automatic fan-out.

## Estate and attention reconciliation

The operator reviews the policy with the managed definitions, installs it and
pins the same exact digest in a separate estate file entry, for example
`nq.labelwatch.escalation-policy`, alongside `attention.labelwatch.policy` and
`attention.phlogiston.policy`. Those existing entries pin attention's own
effective policy; their digests are not interchangeable with this document.
The estate collector reconciles the estate pin, NQ configuration pin and
effective `notification policy` digest. The estate pin is not enforced by NQ:
NQ checks only its own configuration's pin and does not fetch or mutate the
estate registry.

Run `constellation-attention escalation-registry > registry.json` with the
selected evaluator. Check every exported rule/component/class tuple and
the selected Page route against the installed document.
`notification policy --check-registry FILE` validates
a bounded `nq.escalation_registry.v1` JSON export with `anchors` in the same
shape as this document. Every exported tuple must be permitted by the policy.
Each page tuple must also have at least one configured handler carrying its anchor and page
class. `--route REFERENCE` requires that delivery path on the named route.
An anchor-only grant with no deliverable page route fails this check, even
though the document can pass `config check`. The export must include all
page-capable rules, including disabled ones. A subset is allowed because the
example has anchors no current evaluator uses. Attention must generate that
export from its registry rather than copy another manually maintained list.
An exported page anchor absent from the installed document must fail until an
approved document grants it. Component source alone does not establish estate
reconciliation. No check turns a notice into a page.

## Rollout, rollback and acceptance

Review and install the document, compute its exact digest, pin it in the routes
configuration and estate, run `config check` and `notification policy` plus the
attention registry check, then restart the affected daemon and submitting
units. There is no hot reload. Preserve cartography #51 routing: production
`operations`, `operations-discord`, `pagerduty-ops`; qualification
`attention-test`, `pagerduty-test`. The document must list only routes configured
for that NQ instance. It does not rename routes or activate a service.

Rollback restores the previous document and pin together and restarts. Before
or with any binary downgrade, remove `[escalation_policy]` from the
configuration: `NqConfig` uses `deny_unknown_fields`, so older binaries without
this binding refuse the new table. Adding or
removing the table changes the configuration digest; reconcile that pin too.
Removing the document binding disables page authorization; it never restores
a compiled policy. Restore the previous document and pin together to restore
paging. Deleting a still-pinned file refuses notification admission;
observation continues. Reconcile open conditions before removing their
authorization; rollback does not resolve or resend an existing incident.

Acceptance covers the Monitor conformance vector and
response-class refusal, admitting the added remediation page only with a
matching document, unknown rule/component/class and route denials, malformed
enums, duplicate entries, missing pins, mismatch and size refusal before
effects, CLI inspection without a database, attention mirror deliverability,
observation continuing with missing or broken policy, retained missing-policy
page refusals, notice delivery without a document, and unchanged rendered
bytes, redaction, deduplication, retries and retained history. Run
`cargo test -p nq-app` and then the workspace suite under `umask 022`.

Dedup semantics, provider behavior, incident lifecycle, new authority paths,
automatic activation and additional providers are out of scope.

## Deployment note

Package installation remains inert. For a composed installation, follow its
canonical [installed-operations guide](../packaging/debian/OPERATOR-OPERATIONS.md)
and selected collector's admitted procedure. Replacing evaluator or helper
bytes can invalidate native admissions and dependent enrollment; preserve
state, stop the selected writers and submitting units, and reconcile those
dependencies before restarting. This policy feature does not renew them.

Install and pin a reviewed policy through an explicit operator action. Adapt
each document to exactly its configured routes; use per-instance configuration
and estate pins even when source bytes are shared. Route-free instances use an
empty routes list. Preserve the production and qualification route split above.
Policy installation alone does not require a store rollover or schema migration.

## Producer integration and qualification

`fixtures/notifications/condition-page-v2.json` pins a literal common-envelope
vector for NQ and evaluator conformance. V1 histories and local v1 copies remain
supported. A producer must explicitly emit the shared v2 envelope with the
configured route's destination label before it can claim condition-bound delivery.
Attention's `local_page_route_v1_copy` capability describes its older v1 path;
it does not imply v2 support. The producer must advertise and validate its own
compatible mode, and the ordinary installation must validate the exact installed
NQ/producer pair and all reviewed policy tuples. Never strip a condition or lower
the schema to turn a refused Page check into success.

Qualification needs actual native trigger/resolve, exact local artifact and
inspection checks, unauthorized tuple controls, bounded failure custody and
shared golden-vector consumption. A configured handler or a source test does
not establish external delivery or human receipt. No new provider, broadcast or
dynamic plugin interface is introduced by the shared envelope.

## Owner decisions (2026-10-22)

Each deployed instance has its own pin; shared sources are allowed. The
operator-installed configuration is authoritative. Compiled code enforces
schema, bounds, protocol invariants and authorization checks, without a
compiled list of permitted alert identities.
