# Owner-only integration and release authorization

The repository owner selected owner-controlled PR integration and removed all
branch-protection policies and rulesets. The owner manually inspects and merges
PRs; GitHub self-approval is not used or required. Successful exact-head checks
are voluntary integration evidence, not enforced branch rules.

`scripts/authorize_release.py` applies this policy to release source heads. For
each coordinated branch it requires an unprotected exact head, no effective
branch rules or repository rulesets, one unambiguous PR merge into that branch,
and the repository owner as the recorded merger. It then requires the current
push CI run and the branch-role checks on that exact commit. It does not require
an independent PR approval or claim that `mergeable` establishes safety.

The automatic [Security continuity workflow](../.github/workflows/security-continuity.yml)
checks the PR integration tree and the reviewed head, or the exact push.
Linux and Windows independently verify tracked bytes and retained records
for Issue #45, then map each historical occurrence to the selected dependency
scopes. A third job recomputes both receipts from a clean checkout. A partial
rerun cannot mix receipts from different attempts. The workflow uses no
experiment, writer, environment approval or manual dispatch.

All three jobs must succeed on the latest attempt of the latest push run
for the exact main commit. Release authorization binds GitHub Actions job IDs
and the app ID, and still requires the original CI checks.
A green continuity result confirms the record comparison only. An unchanged
package, a missing package and a historical review each keep their original
attribution. None grants a disposition or a monitoring handoff.

## First review when GitHub lists no runtime observation

For an ordinary same-repository PR to main, both existing consumers generate
a review record automatically on Linux and Windows. No manual upload or
owner-supplied JSON is accepted. Both listings must report exactly zero
matching dispatches for the active producer on the reviewed SHA. The
checkout must be the PR integration commit with the event's two parents and
the same tree as the head. The historical archive, ledger, experiment inputs
and supporting files checked by the consumer must match the PR base.

The isolated byte step hashes three pinned historical Issue #45 files and
the two current selection files against their committed digests. The final
step checks the listing, workflow, attempt, runner and input bindings again.
The job summary warns that runtime observation is pending. The retained
`*.pr-review.json` file has status `pr-inputs-verified-runtime-unobserved`. It
is never a confirmed runtime report. A successful PR check in this case
means only that these inputs were verified for owner inspection.

An API error, an incomplete listing, a change between reads or an existing
run with missing, expired, failing or invalid evidence cannot use this
path. A listed observation still needs its original platform jobs, steps
and immutable artifact bytes. Main and coordination pushes and the default
verifier mode still fail without an exact-source runtime observation. A PR
input review cannot qualify a push or authorize a release. In particular,
merging a reviewed PR does not generate the missing main observation.

## Release authorization

Release authorization checks the current candidate evidence in strict mode
before building and before each release write. The plan and configuration must
cover every selected group, with matching commits, versions and JAR digests.
As of 2026-12-30 UTC, installed-client, graphical, hardware GPU and multiplayer
observations are optional. A group with no current observations records
`not-observed` and pins the exact integrated build digest in the reviewed
plan. Each version still needs static API verification. The manifest and
download notes disclose the absence of testing. Any submitted runtime reports
must cover the group and match the current source and JAR. Historical reports
keep their original identities, even for identical JARs. The on-device
checklist in [Issue #46](https://github.com/skyRolly/third-person-readable-maps/issues/46)
remains useful for testing. This change does not resolve a known defect
or alter the independent security requirements in
[Issue #45](https://github.com/skyRolly/third-person-readable-maps/issues/45).

The authorizer also requires the configured release environment and an actual
independent deployment approval for the relevant first-attempt dispatch. Source-bound
artifact verification, dependency security including runtime dependencies,
the separate security observations and publication safeguards remain required.
Candidate rehearsal is non-publishing and cannot authorize a tag, draft,
or public release.

The current integration execution and any unsatisfied gates are tracked in
[Issue #44](https://github.com/skyRolly/third-person-readable-maps/issues/44).
