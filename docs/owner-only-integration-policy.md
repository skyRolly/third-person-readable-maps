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
the same tree as the head. The historical archive, runtime facts, experiment
inputs and supporting files checked by the consumer must match the PR base.
The ledger must also match byte for byte unless the maintenance expansion
below verifies in full.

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
and immutable artifact bytes. The default verifier and coordination pushes
still require an exact-source runtime observation.

## Maintenance expansion with retained audit failures

The December 31 expansion adds the ten remaining maintenance groups to the
three-group ledger. It changes the monitoring inventory while retaining the
same runtime inputs. Both input consumers check the following conditions on
the PR and again on an owner merge. A failed check stops the input review.

- Match the base ledger byte for byte to the predecessor in the
  [retained uploads](version-consistency-1.0.0/current-validation/dependency-review-2026-12-31/failed-reports.zip).
  Check the pinned archive digest, exact members and each original upload and
  report digest. Preserve the failed attempt, companion tool report, selected
  product commit, tree, snapshot and full package inventory for each group.
- Keep every other protected input, the selected heads and evidence, the
  comparison code and production controls unchanged. Compare all historical
  references, per-finding observations and advisory runtime data by value.
- Compare every original finding offline under the active review dates and
  scope rules. Retain the previous keys, original severities and all game
  scopes. Each group must still report a blocking result. Only source-bound
  Low or Moderate upstream warnings with vendor evidence can remain visible
  without blocking. No risk acceptance or closure is permitted here.

Each receipt binds the previous and proposed ledger digests, protected Git
objects, original upload package, failure count and current comparison.
Neither these receipts nor the retained failures serve as a follow-up audit,
a runtime observation or production approval. This comparison cannot qualify
an arbitrary subsequent ledger update. The unchanged-ledger path and the
rules for a listed dispatch stay the same.

## Outbound encoder review

A [dated codec review](version-consistency-1.0.0/current-validation/codec-review-2027-01-01/README.md)
binds the preceding and current ledgers, their selected reports and the
original Linux and Windows archive inventories. The consumer permits only
three source-specific non-applicability decisions for a single advisory
whose required encoder did not exist in the earlier Netty distribution.
The later version remains a positive control. No decoder finding changes.
The proof cannot substitute for a security observation or a release check.

## HTTP format review

The [subsequent comparison](version-consistency-1.0.0/current-validation/http-codec-review-2027-01-01/README.md)
uses the same source and report checks. It binds both HTTP handler
packages in each of three groups to the reviewed 4.1.25.Final archives
and to one advisory. The two platform inventories identify the client
and libraries for the separate class inspection. The later version
supports an affected format and stays blocked. No general exception
for embedded modules, advisory severity or compression is granted.

## Subnet rule review

The [subnet filter comparison](version-consistency-1.0.0/current-validation/subnet-review-2027-01-01/README.md)
uses the original class inventories and separate archive inspection.
Both releases have the rule class. The verifier requires the complete
method evidence and its later positive control, all three original
review keys and their exact scopes. It keeps the 13 later occurrences
and every other decision unchanged. This comparison cannot supply
runtime security observations or any production authority.

## Native engine review

The [native engine review](version-consistency-1.0.0/current-validation/tls-engine-review-2027-01-02/README.md)
requires both launcher uploads and all eight pertinent build uploads
for the five decisions, plus the exact earlier and current audits.
It grants no runtime or release authority.

## LZ4 provider review

The [mixed provider review](version-consistency-1.0.0/current-validation/lz4-provider-review-2027-01-02/README.md)
binds four aggregate and four direct matches to their exact scopes.
It requires both launcher uploads, all 18 build inventories and the
matching reports and graphs. This comparison cannot authorize release
or replace an observed runtime result.

## Legacy XML review

The [4.1.25.Final review](version-consistency-1.0.0/current-validation/legacy-xml-review-2027-01-02/README.md)
relies on three specific build and runtime keys. It verifies six build
uploads and both launcher uploads together with the corresponding
dependency graphs and reports. It does not change the conditions for a
production observation or confer release authority.

## Optional provider review

The [runtime comparison](version-consistency-1.0.0/current-validation/codec-provider-review-2027-01-01/README.md)
requires both operating systems, the exact aggregate classes, the
classifier and companion inventories and three runtime-only ledger keys.
This transition binds the January 1 report to the January 2 scan for 1.17-1.19.2.
Changing any unrelated outcome, adding a build scope or substituting a
different source invalidates the review. All production gates still apply.

## Legacy buffer review

The [buffer API comparison](version-consistency-1.0.0/current-validation/hello-review-2027-01-01/README.md)
checks all three advisory and component pairs in each affected group.
It verifies both feature introductions, all six earlier and seven later
handler classes, their buffer references and both platform inventories.
Each changed report must reproduce the prior report with only the
reviewed outcomes updated. No credit transfers to other handler behavior,
later releases, runtime observation or production approval.

## Native transport review with fresh audit results

A [second dated comparison](version-consistency-1.0.0/current-validation/native-transport-review-2027-01-01/README.md)
covers one change to the reviewed ledger and two corresponding audit
reports. Requiring the old reports to describe the new decisions would
contradict the audit replay. The comparison binds both complete selections,
both ledgers, the handoff source records and the actual failed uploads.
It refuses any unrelated change to a finding or package. For a native
transport the OS rules and both classifier archives must agree between
the old and later games. The ordinary unclassified package checks remain
in force. All groups must retain their original failures outside the
four reviewed occurrences.

The comparison covers a PR opened before the monitoring handoff and an
owner merge after the handoff. It accepts only the two recorded input
pairs. The other protected files and production controls must be identical.
The result is limited to automatic input review. An existing observation
still needs the original jobs and artifacts. Production requires fresh
runtime observations and a complete current disposition.

## Comparison releases outside the product selection

The [publisher comparison](version-consistency-1.0.0/current-validation/publisher-adoption-2027-01-01/README.md)
replays three changed audit reports and ten unchanged reports. It also
replays the complete preceding native transport comparison if its ledger
has not yet reached main. The intermediate selection must be identical
on both sides. The publisher examples are outside the release plan.
Their packages cannot replace selected packages. Both the literal LZ4
publisher build and the exact upstream version require separate query
results and a pinned payload comparison. Other suffixed versions receive
no credit from this comparison. The automatic result does not establish
runtime safety, approve an advisory or authorize publication.

## Embedded components in the maintenance audit

The [embedded dependency review](version-consistency-1.0.0/current-validation/aggregate-audit-2027-01-01/README.md)
pins the specific predecessor and successor ledgers, the complete
selections and both audit sources. It replays the initial 13 reports and
only the three expanded follow-ups. Every earlier record must remain
unchanged. Only known, still-blocking findings can replace the new
component matches. Automatic verification cannot infer a runtime
observation or a security disposition from the identity comparison.

## Owner integration when the main SHA has no observation

The two automatic consumers can verify the inputs on an ordinary owner
merge to main. The pushed commit must have exactly two parents. Its first
parent must be the previous main tip. Its tree must match the second
parent, the same-repository PR head. Use a merge commit with an unchanged
integration tree for this path. A fast-forward, squash, rebase, force
update or change to protected evidence inputs cannot qualify.

Each consumer requires the newest PR run for that workflow and second
parent to have succeeded. Both platform jobs must include all five
successful validation and retention steps in that attempt. The listing, exact jobs, source and five local input hashes
are checked again on main. The independent security continuity workflow
still compares the two platform receipts. No PR archive is promoted.

With two complete zero-result dispatch listings, the retained main record
is a separate `*.main-review.json` with status
`main-inputs-verified-runtime-unobserved`. This permits an ordinary input
review only. A failed, incomplete or expired observation cannot be replaced
with that record. The actual runtime observation remains outstanding.

## Production runtime evidence

Before production builds and again before every release write, the
authorizer requires both observation profiles on the exact main commit.
The newest dispatch must have succeeded. The original per-profile
attempt rules still apply. The auditor checks four
distinct successful platform jobs and streams all six immutable archives
from that dispatch, checking their sizes and digests. Only the GitHub API
receives the auditor token. The selected run, attempts, jobs and artifacts
must still match after the downloads. Missing or changed evidence stops
authorization even when the automatic main jobs passed.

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
or alter the independent runtime security observations in
[Issue #45](https://github.com/skyRolly/third-person-readable-maps/issues/45).

Each download line names the exact JAR from the manifest. Games that share a
JAR can require different Java versions. For example, 1.17 and 1.18 use the
same file with Java 16 and Java 17 as their respective minimums. Compare the
file's SHA-256 with its entry in `SHA256SUMS`. Assembly checks the copied
files, and the draft uploader checks the actual payload against the verified
bundle digest before each upload.

As of 2026-12-31 UTC the repository owner authorizes each production operation
by starting a fresh first-attempt run of Coordinated release on main.
Use `prepare-draft` first and inspect the verified assets before a separate
`publish` dispatch at the same commit. The authorizer checks the repository,
live run, workflow, owner and requested operation before building and before
each write. Integration, a dry run and a retry grant no publication authority.

The write job still uses `release-draft` or `release-publication`. The project
does not require an additional deployment reviewer. GitHub enforces any
configured protections. A configured reviewer rule still requires an explicit
independent user approval for this run and environment with self-review
disabled. Missing environment metadata at write time blocks the operation.

The historical Issue #45 account assessment is outside release prerequisites
by owner decision. Its outcome remains unknown. No absence of exposure,
permission change, rotation or revocation is inferred. Current credential
isolation, source-bound artifact verification, dependency and Gradle review,
independent security observations and publication safeguards remain required.
Candidate rehearsal is non-publishing and cannot authorize a tag, draft,
or public release.

The current integration execution and any unsatisfied gates are tracked in
[Issue #44](https://github.com/skyRolly/third-person-readable-maps/issues/44).
