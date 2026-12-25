# Dependency submission split and PR94 maintenance decision

## Proposed PR92 and PR93 source admission

This proposal adds the published PR92 and PR93 producer commits and their exact
candidate trees to the data-only writer policy. The corresponding maintenance
refs are admitted only for those exact trees; a later PR head needs a separately
reviewed policy update. The two PR branches additionally require their exact
commit IDs. Each source pins its own generator workflow and helper hashes.
Original PR94 policy entries and their source identities remain unchanged.

Read-only producer artifacts were observed for both candidate heads. Offline
validation checks their data and provenance without posting a snapshot or
establishing live submission. This proposal is not active until its source is
integrated into the default branch. A successful submission does not prove
non-default-branch indexing, security acceptance, game validation or release
authorization. PR92 and PR93 require separate owner maintenance decisions for
their inherited advisory matches.

## Staged maintenance producer admission

The first phase prepares admission for the exact reviewed maintenance trees.
The second phase requires consistency on the real branch tips. A maintenance
branch cannot produce its post-integration snapshot until the default branch
recognizes its producer, while the live consistency check cannot establish
alignment before integration. Use separate observations for these phases.

| Product | Candidate commit | Reviewed maintenance tree | Ordinary CI |
| --- | --- | --- | --- |
| #92 | `e76eb45fc38ceeb8d403c7f7d1486bdcb9707180` | `3a99ab5eb8401b89cd284cfc16fb9a3b6d65c8b8` | [#122 run](https://github.com/skyRolly/third-person-readable-maps/actions/runs/50499156748) |
| #93 | `8145c6b225c8969547d3438dc0f6e071a436cbcd` | `b2b5b88124593c264c0addfe8808dd07c6c03ba4` | [#123 run](https://github.com/skyRolly/third-person-readable-maps/actions/runs/50499160966) |
| 26.3 | `92b9ae3c23e6b8e9ef6f67a0c863ec2fd6f4c9e3` | `cc91b5bd73fe34f694a4aa4806acf372fd05b190` | [read-only dispatch](https://github.com/skyRolly/third-person-readable-maps/actions/runs/50508779401) |

The cleanup successors keep the original stage observations and have their own
ordinary CI. Their exact trees and producer identities are separate records.

| Product | Candidate commit | Reviewed maintenance tree | Ordinary CI |
| --- | --- | --- | --- |
| #92 | `9b1dc422903e2bc8370bccf96be40eaa9905d7ef` | `33f70914b8d79693747ec189e4b20959c0544d91` | [read-only dispatch](https://github.com/skyRolly/third-person-readable-maps/actions/runs/50511304147) |
| #93 | `3f146643faa912b15e0838fd7d459123e0c56981` | `7fa2dab14190e6ba16f255fc4bf6b6e072a3bcd3` | [read-only dispatch](https://github.com/skyRolly/third-person-readable-maps/actions/runs/50511309909) |

The coordinated cleanup selection in `docs/coordinated-sources.json` records
one successor for every supported group. The 26.3 successor is
`a7aef73c24f7c26dd0a6e24977e70ff7a8d87b86`, with tree
`27e1e9d982e1da4d292abb7567e8e83228ad7ad8`. Its maintenance-tree policy
record pins the existing reviewed workflow and generator hashes. The earlier
33 producer records and their source identities remain valid. Each other
staged source has its own read-only CI run in the coordinated selection. The
two corrected maintenance candidates also have exact PR integration evidence.
[#125](https://github.com/skyRolly/third-person-readable-maps/pull/125)
[#126](https://github.com/skyRolly/third-person-readable-maps/pull/126)

For PRs #121 and #118, coordination CI verifies this staged selection, the
unchanged monitored refs, each product's 61-path manifest and every source's
own Linux, Windows and dependency-graph jobs. The report identifies live
shared-file drift separately. Push CI on `main` and all other coordination
events continue to require the existing selected-source shared-file check.
That check compares recorded source pins; by itself it does not verify that
every public ref still points to those commits. The separate final-live check
verifies actual refs and owner-integrated maintenance trees. Neither the staged
result nor a product dispatch replaces formal PR integration checks. The
automatic exact-source security jobs and release authorization are unchanged.

The registered Log4j runtime reachability workflow is also the independent
manual producer for general dependency observations. A dispatch on the exact
reviewed source must complete both read-only evidence matrices; ordinary CI
then verifies the applicable jobs, run identity and retained artifact bytes.
The ordinary CI workflow retains the strict selected-source comparison on
main, so an unrelated live source drift cannot invalidate a successful manual
observation, nor can a successful observation satisfy the live release gate.
When the PR head tree equals the integration checkout tree, the exact head
commit can remain the observation source, including for a fork. A fork PR, or
a PR whose integration tree differs from its head, must first prove that the
checkout is the PR merge ref and that its two parents are the event's base and
head commits. A different integration tree requires an observation of the exact
integration checkout commit. The observation must still come from the reviewed
workflow in this repository, with exact-commit jobs and artifacts on both
platforms. An owner must review the exact source and any authorized observation
route before making that commit available to the trusted workflow. A head-only
observation for a different tree, a different merge commit, a fork workflow
run, or an incomplete observation does not satisfy the check. This is not
authorization to run a restricted experiment, merge, or release.
The reviewed observation workflow names each retained artifact with its run
attempt. A successful rerun can therefore be used only when both platform
jobs and every required artifact are bound to that same attempt; evidence from
different attempts is never mixed within a profile. If a later successful
attempt contains only successful jobs from the other profile, has complete
job metadata, and has no artifacts for this profile, the verifier may use this
profile's complete earlier attempt. It records up to three such omitted
attempts and rechecks them after verifying the artifact bytes. Every selected
and omitted attempt must have its own successful, exact-source run record.
An ambiguous or failed later attempt, or any later job for this profile,
blocks this fallback. A newer queued first attempt does not displace a
completed observation while GitHub metadata proves
that no job started and no artifact exists. A failed or cancelled first
attempt is treated similarly only when all four platform jobs prove that the
security observation steps were skipped, source-bound validation did not
fail, and no artifact exists. The report lists such runs and rechecks their
state. A running, ambiguous, incomplete, or actually executed newer
observation continues to block an older result. Earlier results are never
silently promoted over an observed security failure.
The producer workflow requests 30-day retention for its required artifacts. A
new automatic check or retry fails closed if any required artifact is missing
or expired, even when an earlier check passed for the same commit. Preserve the
earlier result as historical evidence; metadata or a digest alone does not
replace verification of the retained bytes. The current workflow cannot read
an external archive as a replacement. A new complete, independently
authorized exact-source observation is required when its artifacts are gone;
this does not authorize running a restricted experiment.

1. Run `python3 scripts/verify_staged_maintenance.py --objects PATH` with the
   reviewed commits available in local Git stores. Repeat `--objects` for
   additional stores. The coordinator checkout is also searched; unavailable
   default-branch bytes leave deployment unconfirmed without hiding staged
   results. The command uses read-only GitHub metadata and checks
   the current refs twice, the proposed policy's exact trees and producer
   digests, and the original Linux, Windows and graph jobs. PR evidence also
   requires the exact two-parent preview and both integration jobs. Dispatch
   evidence is limited to ordinary product validation. Keep review refs
   available through the transition.
2. Run `python3 scripts/verify_coordinated_sources.py --fetch-missing` for the
   full 13-group proposal. The command fails if any declared version, exact
   source, watched ref, PR, producer pin, canonical file or required CI job
   differs. `--require-live` also requires the actual live shared comparison.
   Review #121 as the complete coordinated controller proposal, not the
   original four-record bootstrap. Relative to main `386af390`, the policy
   retains all 13 baseline records and adds 21: ten #92 records (five exact
   commits on the named fix ref and five corresponding maintenance trees),
   eight #93 records (four exact commits and four corresponding maintenance
   trees), and three `mc/26.3` records (one exact commit/tree and two exact
   maintenance trees). All 34 records retain both producer control hashes;
   the writer accepts this exact ordered policy. Deployment makes all listed
   identities eligible for the existing data-only submission route when a
   later push meets every admission and validation condition, not just the
   final coordinated candidates. It adds no new 26.3 candidate-ref authority
   and grants no write credentials to product code. The owner must review
   this full scope before manually integrating the controller.
   The read-only admission job checks the source before the writer job can
   receive write permission. The writer verifies the source and data again.
   Require the existing automatic exact-source security checks to pass at the
   actual controller source. An absent observation fails those checks. Owner
   integration of this controller has the limited scope of producer admission.
   #118 carries the same controller changes for compatibility and can follow
   separately if its remaining synthetic contract is needed.
3. Confirm the exact guard, policy and security routing on the actual default
   ref before advancing product heads. The #92 and #93 producer records
   require their named PR refs, exact commits and exact trees. Obtain actual
   PR CI, independently review the advisory comparison, and confirm a trusted
   submission receipt for each source before its separate maintenance decision.
   A subsequent candidate commit or a different target tree needs its own
   evidence and policy review. The 26.3 proposal needs a separately inspected
   owner integration route to `mc/26.3`.
   After the candidate heads and maintenance branches have actually advanced,
   `verify_coordinated_sources.py --fetch-missing --final-live` checks every
   real candidate head and every owner-integrated maintenance PR, including
   the exact merged tree and original ordinary CI. It refuses incomplete or
   moved sources and does not authorize a merge or release. This read-only
   result does not update the retained current selection or monitoring pins.
   Main CI continues to require its existing selected-source comparison until
   a separately reviewed source-bound selection migration is in place.
4. Use `--require-live` to assert live equality while the selected legacy refs
   still match this plan. It records the original projection sources separately
   from the actual refs and separately attests any cleanup successors. If the
   cleanup successors are chosen, propagate the common verifier changes and
   reviewed manifest across the full supported set. Record the new exact heads
   in a new verified selection and run `validate_current_evidence.py`,
   `check_shared_verifier_sync.py --fetch-missing`, and the existing release
   verification on the resulting sources. `verify_staged_maintenance` grants no
   merge, release or security acceptance authority. The release authorizer still
   requires recorded owner integration, real current push CI and security evidence.

## Owner decision and exact scope

On 2026-12-13 the owner explicitly adopted the proposed policies and asked the assistant to proceed with all available implementation and validation, handing off only actual environment or execution limitations.

For PR #94, maintenance integration may proceed while the documented inherited Minecraft 26.3 dependency findings remain open. The recorded historical comparison is 11 inherited package/advisory pairs, zero introduced and zero resolved, plus one separately attributed inherited LZ4 advisory found in the primary maintainer feed. This is a scoped acceptance for the maintenance integration decision. It does not declare Minecraft globally unaffected, close the security/monitoring issue, approve a release, or authorize automatic merging.

The owner also selected read-only dependency generation followed by an independent trusted data-only writer, replacing the managed same-job generation/submission model after the replacement is ready.

The reviewed product source is a50c1b4405e8679b698da2c25069165bbfcef8e5; its actual target is 4970ce62eab73a99f27a8d01c23c42fc2d206d95. The preceding pilot passed 50 selected Linux and 44 selected Windows ordinary regressions, both clean builds, static API linkage and exact-source checks in [run 49067311539](https://github.com/skyRolly/third-person-readable-maps/actions/runs/49067311539). These results keep their original source and scope. Subsequent CI/controller changes require their own focused evidence.

The existing [owner-only integration policy](owner-only-integration-policy.md) still applies: the owner manually inspects and merges PRs. Exact-head checks are voluntary integration evidence. This document records the explicit conversation decision; it is not a fabricated GitHub review or merge event.

## Implementation

The product workflow dependency-split-generate.yml runs only actual pushes to mc/26.3 or fix/maintenance-26.3-verifier-safety. Its job has contents:read and checkout does not persist credentials. The pinned Gradle setup installs dependency graph integration; a reviewed helper executes Gradle with an explicit environment containing build tools and public source metadata but no repository token or Actions command channels. It inventories the original tracked source before and after resolution.

The dependency artifact contains exactly snapshot.json and provenance.json. A separate diagnostic artifact retains source inventories and the original generation log. Snapshot SHA/ref identify the actual product source. They are never rewritten to the default branch to manufacture indexing.

The trusted default-branch workflow `dependency-split-submit.yml` reacts to a
successful producer push on an admitted branch. Its `admit` job has
`actions: read` and `contents: read`. It validates the run and its attempt,
the live branch and commit tree, the pinned producer controls, and the bounded
artifact and snapshot. It retains its own validation receipt. A refusal fails
the job and prevents scheduling the `submit` job with `contents: write`.

The separate `submit` job starts only after successful admission. It repeats
the full validation against the same producer run and attempt, rechecks the
live branch, then posts only the verified snapshot. Both jobs check out only
the validator and policy from the trusted `github.workflow_sha` and discard
checkout authentication. Neither job checks out, imports or executes product
build code. The policy is `.github/dependency-submission/pr94-producer-policy.json`.
The admission receipt does not establish submission, indexing or monitoring.

A retry of the **same trusted writer workflow run** first attempts to recover
an existing accepted submission receipt. Recovery requires the original commit,
tree and controls, not the current branch tip. If the branch advanced, rerun
the failed writer job rather than all jobs: fresh read-only admission still
requires the live branch. Recovery authenticates the writer run, receipt
artifact digest and source identity, and never issues a second POST. The
original artifact is not overwritten.
Recovery reads the producer's original attempt-specific run record and checks
its stable identity against the run-level record. A later producer attempt does
not invalidate an already accepted, fully verified receipt. A first POST still
requires the producer attempt to be current as well as the branch to be live.

New trusted writer receipts also retain the exact validated producer archive
and its bounded source metadata inside the same artifact. If the producer
artifact expires first, a writer-only retry can verify those retained bytes,
the trusted writer controls, the original producer run and source identity,
and the receipt without another POST. A prior receipt created before this
retention format cannot supply missing producer bytes; reconcile it manually
when its original artifact is unavailable. A missing or corrupted retained
archive never authorizes a new submission.

If no matching receipt exists, a retry may make a first POST only when the
complete GitHub job metadata for every earlier attempt proves that the named
submit step was skipped. Each job must match the trusted writer run, attempt,
and controller commit; the exact controller workflow bytes must also match the
reviewed retry contract. Missing, ambiguous, duplicated, incomplete, or
executed steps fail closed; at most 20 writer attempts are considered. A
fresh POST repeats both live-branch checks and records a local intent before
the network call so its receipt is retained on that retry. A changed branch,
an expired or mismatched receipt, or an uncertain prior attempt still refuses
submission. This narrow proof does not establish that a step which started
failed before its POST. After a new POST, the writer emits a bounded
acceptance checkpoint to its
trusted job log immediately after HTTP 201 acceptance, before publishing the
local receipt. If the upload is missing, independently inspect the original
writer job log for the exact producer run/attempt, commit/ref/tree, artifact
and snapshot digests, and accepted snapshot ID/result. Retain that log as
separate acceptance evidence; do not manufacture an uploaded writer receipt.
If no such evidence survived, treat the outcome as unknown and seek GitHub
confirmation instead of retrying submission. The documented dependency
submission endpoint has no exact-snapshot receipt lookup. There is therefore
an irreducible interruption window between server acceptance and durable
client evidence. This retry protection is scoped to a writer run, not a new
producer run or a separately created controller run. Neither admission nor
an aggregate SBOM establishes acceptance of a particular POST.


The policy retains the original workflow and helper digests as its baseline.
It separately admits the reviewed PR #94 successor commit
`f6693ccf90661e0196f56b49397db34c55dcd227` on its existing head branch and
tree `dc5c4f629c45868be3944485224191d5d5451669`. The same exact tree is
admitted on `mc/26.3` after an owner integration, because the resulting commit
identity is determined by the owner. The successor helper is accepted only for
a listed exact source. When no exact source matches, the writer falls back to
the baseline digests, preserving baseline producer coverage on other trees of
the permitted branches. Unlisted helpers continue to fail closed. The workflow
digest remains unchanged. These rules do
not authorize another branch, expand the writer's permissions, establish a
successful submission, or extend the scoped security decision.

The later bounded diagnostic-test correction is admitted as candidate commit
`24eef4e5e0a4f17aa5c8e6528509091c832b2d1a` and tree
`186d848ad610fa68aff7f53ec5563b4931f31e61`. The same tree is admitted on
`mc/26.3` after owner integration. The earlier exact source entries and
baseline digests remain accepted, with the same producer control hashes.

The manual workflow report-name correction is admitted as candidate commit
`a1b72f8c129f1794e03e52a23c954a29600d134e` and tree
`16d1b8257fe0e5ca1cd5ebeee35d3f8cb60b2de8`. The same tree is admitted on
`mc/26.3` after owner integration. All earlier entries and controls remain in
force; this admission does not change the producer or writer permissions.

The 26.3 report followup in draft PR #104 has preview tree
`c5dd755e0c333f15e4e3b38879a228d9279c0f81`. This proposal adds that tree
only for `refs/heads/mc/26.3`, with the same reviewed producer controls used by
the earlier 26.3 entries. It retains all existing exact entries and does not
admit the report followup branch as a producer. The policy is not active until
the owner independently reviews and integrates it. If the eventual integrated
tree or control bytes differ, the new source must be reviewed again.

After any owner integration, verify the actual base branch and an eligible
read-only producer run, then independently check the data-only writer receipt
against its exact source and run. Retain the previous monitoring and audit
evidence; a proposed policy or a successful ordinary PR build is not an active
monitor, a new source-bound security audit, or a submission. Do not retire
existing coverage until its replacement is operationally verified. Accepted
submission does not prove non-default-branch indexing, security acceptance,
game validation or release authorization.

The writer defaults to validation without submission; actual API posting requires its explicit live --submit mode. Offline validation and the isolated source demonstration cannot submit. HTTP 201 with SUCCESS or ACCEPTED is recorded as submission acceptance; the receipt continues to distinguish this from alert indexing, notification continuity or release readiness.

This arrangement removes repository write authority from product execution. It is not represented as a hostile-process sandbox: the read-only generator uses ordinary isolated GitHub runners and controlled child environments.

## Focused verification and unchanged work

The main proposal adds explicit tests for generator provenance and source invariants, writer admission and transport, and branch-and-path workflow coverage. Migration-only PRs use the focused tests and actionlint instead of the existing main CI and credential workflows. The credential workflow also excludes those exact migration paths on main pushes. The focused workflow covers those same paths on main PRs and pushes, as well as pushes to the proposal branch. Main CI retains all pushes to main and coordination/**, including migration-only changes, so the release coordinator can obtain its required ci.yml push result for the exact main SHA. The existing job bodies, branch filters and unrelated source coverage remain intact. The legacy jobs are not marked as successfully executed when path filters avoid them.

Exact legacy job-body comparison was a one-time migration check. Ongoing contract tests protect branch triggers, required job identities, core release checks, and exact migration-path coverage while allowing routine action-pin and comment updates, including the repository's weekly Dependabot maintenance.

The product's legacy full CI remains available only by explicit manual dispatch and is labeled accordingly. A separate Maintenance validation workflow runs on the two permitted product push branches and same-repository PRs from the named #94 maintenance head; it provides ordinary builds, selected Linux/Windows regressions, static linkage and source inventories. Differently named future PR heads are outside this automatic maintenance scope. It does not claim the entire legacy suite or game/runtime acceptance. This migration does not call vulnerability-reproduction or credential-exercise workflows.

The isolated verification branch has no product manifest at its root. It carries a hash-checked inert bundle, restores the exact reviewed product and generates a snapshot with controller and product identities separately recorded. Its output is explicitly isolated-pilot and cannot be posted by the production writer.

## Deployment order and stop conditions

Automatic coordination CI and the Log4j workflow verify independently observed
security evidence for their exact source and platform. The legacy experiments
remain confined to explicit manual dispatch; the automatic jobs keep their
required failure when evidence is missing. Changes to workflow routing are
effective only at the GitHub revision that owns the event. In particular, a
proposed `workflow_run` change does not affect the active default-branch writer.
Verify both routes in the deployed source before updating a product branch.

1. Review the trusted main proposal and its focused checks, source-generation observation and data-only dry-run receipt. Keep production settings unchanged while the replacement is not available.
2. The owner manually merges the trusted main proposal. Confirm the writer and its policy exist on the actual default branch; merely publishing them on a side branch does not activate workflow_run.
3. Confirm the product proposal contains the exact policy-pinned generator workflow/helper and the bounded automatic maintenance workflow. Preserve the original a50 source lineage and the actual product target.
4. At the coordinated cutover, replace only GitHub's managed Automatic dependency submission setting. Keep Dependency graph, Dependabot alerts, malware alerts and other existing protections enabled. Do not describe a review branch or a dry-run as an already active replacement.
5. Update the existing #94 product branch through a lease-checked fast-forward, then inspect its actual automatic maintenance checks and producer run. Verify that the trusted writer consumes the matching successful producer artifact, submits that exact source snapshot and retains its own receipt.
6. Present the exact #94 head/base and finite remaining findings to the owner for manual integration. Do not automatically merge, queue, tag or publish a release.

The implementation should stop for a concrete changed source, failed validation, absent default-branch writer, missing setting authority or source-lease mismatch. The handoff must identify that exact condition and the prepared files/commits; it must not restart all thirteen products' unchanged work or ask again whether the accepted policies should be used.

## Monitoring and release boundaries

At the PR94 stage, automatic dependency submission was a repository-wide setting and the replacement writer admitted only mc/26.3 and fix/maintenance-26.3-verifier-safety. The other twelve product groups retained their repository-authored contents:read dependency-generation and artifact jobs. Those retained captures do not establish a trusted writer, default-branch indexing or notification delivery for those groups. The proposed additional PR92 and PR93 admission above does not change that indexing limitation.

The existing scheduled maintenance audit still selects the three integrated product branches. The scheduled legacy audit remains configured for ten candidate groups, but all ten recorded candidate pins currently differ from their public branch heads; its source verifier rejects that mismatch before generation. This is a pre-existing monitoring limitation retained by this proposal, not evidence of current successful scheduled capture and not an additional gate on the scoped #94 maintenance decision.

The managed tasks observed previously used Contents:write with persist-credentials:true and executed the repository Gradle wrapper in the same job before snapshot submission. [Existing base task](https://github.com/skyRolly/third-person-readable-maps/actions/runs/49055544307/job/150894595546).

Those non-default-branch snapshots were accepted without updating repository dependency results. The replacement's truthful product snapshots have the same indexing limitation. Multi-branch monitoring therefore remains an explicit separate design and operational-verification task. Do not claim alert delivery, retire established coverage, or falsify the snapshot's source ref merely because a POST succeeded.

Installed Minecraft, native game libraries, GPU rendering, multiplayer acceptance and release authorization remain separate. The maintenance policy does not waive any owner-designated requirement outside this stated scope.
