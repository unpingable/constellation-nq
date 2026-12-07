# Constellation NQ contributor guidance

`constellation-nq` is a public developer-preview Rust workspace. Preserve the
`nq-*` crate, binary, schema, service, and filesystem identities unless a
separate compatibility decision authorizes a change.

Use `unpingable/constellation-nq` on GitHub and `dev/operator-beta` for
incremental product development. Apply applicable fixes from pinned Main or Ops
maintenance builds to that line in the same work item. Record the exact source,
package and configuration identities for a release or maintenance deployment.

A reviewed worker change is **ready for integration**. Give the integrator the
target branch, accepted revision and scoped evidence. The integrator merges the
reviewed result, runs the affected checks on the integrated tree and verifies
the exact target tip by remote readback when publication is authorized. Record a
pending publication action when the grant ends locally.

Preserve correctness, authority, compatibility and recovery in ordinary
development, versioned releases and maintenance. Review unsafe changes for
soundness and changes to safe helpers or state used by unsafe code for their
effect on its assumptions. For stateful behaviour, check the transition
model and invariants. For persistence or recovery, check whether interruption
evidence still applies. Revisit guarantees affected by dependencies, build
settings or targets. For defect fixes, ask whether the defect exposes an
undocumented invariant or inadequate validation. Ordinary covered changes need
nothing more.

For consequential changes, record the property, where it must hold and what
would falsify it. Maintaining the affected [invariant evidence](docs/INVARIANTS.md)
is part of accepting the change. Use [Development](docs/DEVELOPMENT.md) for the
review note and local checks, and the existing operations and rollover
procedures for package changes, backups and recovery.

Public changes must describe implemented behavior and stated limits precisely.
Do not claim production deployment, authority transfer from classic NQ,
complete host qualification, a general provider integration, or automatic
service activation. Package installation remains inert: it must not create
configuration, initialize state, admit helpers, or enable/start services.

Keep product fixtures distinct from qualification records. Do not add local
campaign artifacts, VM images, package outputs, credentials, account
configuration, or runtime databases to Git. Release changes require the focused
gate in `docs/PUBLIC_RELEASE.md`; only the release owner may create a new release
tag or change remote visibility. Do not move a frozen tag. Keep all
versioned descriptors in `profiles/manifest.json` and their limits explicit.

The workspace requires Rust 1.94. Prefer focused tests for a changed component;
run the complete release gate only under the release owner's recorded resource
envelope. Do not force-push, rewrite history, or alter a frozen tag.
