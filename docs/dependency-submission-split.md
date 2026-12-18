# Dependency submission split and PR94 maintenance decision

## Proposed PR92 and PR93 source admission

This proposal adds the published PR92 and PR93 producer commits and their exact
candidate trees to the data-only writer policy. The corresponding maintenance
refs are admitted only for those exact trees; a later PR head needs a separately
reviewed policy update. The two PR branches additionally require their exact
commit IDs. Each source pins its own generator workflow and helper hashes.
Original PR94 policy entries and their source identities remain unchanged.

On 2026-12-16 the maintenance bases advanced to
`a7a218ae6bd6b1b82abefaf13be88a2a8fd7903e` for 1.21.11 and
`7a7c9655c5db82ca50039c4fc9f04752ff2f0119` for 26.1-26.2. The existing
candidate heads conflict with those bases in their CI workflows. Prior target
tree entries are retained as historical identities; they do not establish the
current merge trees. Reconcile each candidate and independently review any
new exact source before changing its policy entries.

Read-only producer artifacts were observed for both candidate heads. Offline
validation checks their data and provenance without posting a snapshot or
establishing live submission. This proposal is not active until its source is
integrated into the default branch. A successful submission does not prove
non-default-branch indexing, security acceptance, game validation or release
authorization. PR92 and PR93 require separate owner maintenance decisions for
their inherited advisory matches.

## Owner decision and exact scope

On 2026-12-13 the owner explicitly adopted the proposed policies and asked the assistant to proceed with all available implementation and validation, handing off only actual environment or execution limitations.

For PR #94, maintenance integration may proceed while the documented inherited Minecraft 26.3 dependency findings remain open. The recorded historical comparison is 11 inherited package/advisory pairs, zero introduced and zero resolved, plus one separately attributed inherited LZ4 advisory found in the primary maintainer feed. This is a scoped acceptance for the maintenance integration decision. It does not declare Minecraft globally unaffected, close the security/monitoring issue, approve a release, or authorize automatic merging.

The owner also selected read-only dependency generation followed by an independent trusted data-only writer, replacing the managed same-job generation/submission model after the replacement is ready.

The reviewed product source is a50c1b4405e8679b698da2c25069165bbfcef8e5; its actual target is 4970ce62eab73a99f27a8d01c23c42fc2d206d95. The preceding pilot passed 50 selected Linux and 44 selected Windows ordinary regressions, both clean builds, static API linkage and exact-source checks in [run 49067311539](https://github.com/skyRolly/third-person-readable-maps/actions/runs/49067311539). These results keep their original source and scope. Subsequent CI/controller changes require their own focused evidence.

The existing [owner-only integration policy](owner-only-integration-policy.md) still applies: the owner manually inspects and merges PRs. Exact-head checks are voluntary integration evidence. This document records the explicit conversation decision; it is not a fabricated GitHub review or merge event.

## Implementation

The product workflow dependency-split-generate.yml runs only actual pushes to mc/26.3 or fix/maintenance-26.3-verifier-safety. Its job has contents:read and checkout does not persist credentials. The pinned Gradle setup installs dependency graph integration; a reviewed helper executes Gradle with an explicit environment containing build tools and public source metadata but no repository token or Actions command channels. It inventories the original tracked source before and after resolution.

The dependency artifact contains exactly snapshot.json and provenance.json. A separate diagnostic artifact retains source inventories and the original generation log. Snapshot SHA/ref identify the actual product source. They are never rewritten to the default branch to manufacture indexing.

The trusted default-branch workflow dependency-split-submit.yml reacts to the completed producer. It checks out only its own trusted workflow revision's writer and admission policy. This fresh job holds actions:read and contents:write, validates the source run, current permitted branch, commit tree, reviewed producer bytes, bounded artifact and dependency data, and submits only that JSON. It never checks out, imports or executes product build code. The pinned producer policy is .github/dependency-submission/pr94-producer-policy.json.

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

The proposed followup also identifies the 26.3 maintenance push
`9101a822d24ac797e24a63c94c885730c2751864`, tree
`8702379573d133fc25a38400962943e75fe7950f`, whose producer workflow
updates the pinned setup-gradle action to 6.5.0. The exception is bound to that
exact branch, commit, tree, workflow digest and generator digest; it does not
admit another changed workflow or a later branch head. The previous producer
entries and fallback controls remain unchanged. This is a proposal for
independent review, not an active policy or evidence of submission or indexing.

The same local proposal records exact candidate commits and prospective target
trees for the reconciled 1.21.11 and 26.1-26.2 maintenance branches. Those
commits require independent review, exact-source hosted Linux and Windows checks,
and a fresh producer observation before any owner integration decision. If a
branch or target moves, re-evaluate its source binding; historical entries do not
authorize a changed source. These entries do not dispose of security advisories.

The later fixture-reader proposal uses candidate commits
`80d3569c2bfebb290a2cc2fc145be93c5e9f9061` and
`db0a5ee5d72aed5f8aec8d849fc712f84d0554f4`. Their preceding local proposal
identities, `986a96834fec2a8a78bcc927a95441f7928cc4cc` and
`5149f00eb2a4898b40202cc6854c416603bcacbb`, remain in history and evidence;
they are not admitted by these replacement proposal entries. None of these
successors is the current PR head, and this policy is not active on main.

The later wrapper-checkout proposals use candidate commits
`44bd95508ef8c0e242262b9cc6a5c40970a60923` and
`197e09ed933546b7e8abd741ed7cd919e62e5d01`, with respective trees
`da2fcb1228fdcefb3e5a02e38e2847e1358bbf81` and
`d3600b85773d624c6dfec3f2ca9d84234826bfcb`. The proposal retains all 20
previous entries and adds the two candidate identities and two prospective
maintenance-tree identities. The updated generator digest is pinned for each.
The usual 20-entry limit remains in force for every other policy. This single
24-entry transition is admitted only when the complete canonical policy object
matches the explicit SHA-256 in the writer, after the normal identity and
control-file checks. This is a proposal requiring independent security review;
it does not activate a writer, establish indexing, or authorize integration.
The 26.3 wrapper successor requires a separate exact-source policy transition.

The later runtime-home documentation proposals preserve every one of those 24
entries and add candidate commits `e76eb45fc38ceeb8d403c7f7d1486bdcb9707180`
and `8145c6b225c8969547d3438dc0f6e071a436cbcd`, with respective trees
`3a99ab5eb8401b89cd284cfc16fb9a3b6d65c8b8` and
`b2b5b88124593c264c0addfe8808dd07c6c03ba4`, plus the corresponding target-tree
identities. The two producer control files retain the preceding reviewed bytes.
Only the complete canonical 28-entry object is admitted by the additional
digest; the 20-entry general limit and the exact 24-entry transition remain.
This is an inactive proposal requiring independent security review, not a
writer activation, submission, security disposition or integration approval.

After any owner integration, verify the actual base branch and an eligible
read-only producer run, then independently check the data-only writer receipt
against its exact source and run. Retain the previous monitoring and audit
evidence; a proposed policy or a successful ordinary PR build is not an active
monitor, a new source-bound security audit, or a submission. Do not retire
existing coverage until its replacement is operationally verified. Accepted
submission does not prove non-default-branch indexing, security acceptance,
game validation or release authorization.

The writer defaults to validation without submission; actual API posting requires its explicit live --submit mode. Offline validation and the isolated source demonstration cannot submit. HTTP 201 with SUCCESS or ACCEPTED is recorded as submission acceptance; the receipt continues to distinguish this from alert indexing, notification continuity or release readiness.

If a submission attempt does not produce a confirmed API response, the outcome
is unknown, not a confirmed refusal. If acceptance was confirmed but the receipt
could not be fully recorded, its persistence is unconfirmed. The writer stages
the complete receipt in a private sibling directory and atomically replaces
the output path only after the write closes successfully. A failed staged write
does not expose a partial new receipt to the workflow's artifact upload.
An existing receipt is not evidence for a different run or attempt. This does
not guarantee persistence after a power loss. Reconcile with GitHub before retrying
either case. The unknown-outcome diagnostic includes only a bounded error
category and an HTTP status for an HTTP error or a non-201 response, when the
status is valid; it does not print response bodies or URLs. Pre-submission
refusals use fixed validation messages; unexpected
parser or transport errors are also reported by category rather than by their
untrusted exception text.

This arrangement removes repository write authority from product execution. It is not represented as a hostile-process sandbox: the read-only generator uses ordinary isolated GitHub runners and controlled child environments.

## Focused verification and unchanged work

The main proposal adds explicit tests for generator provenance and source invariants, writer admission and transport, and branch-and-path workflow coverage. Migration-only PRs use the focused tests and actionlint instead of the existing main CI and credential workflows. The credential workflow also excludes those exact migration paths on main pushes. The focused workflow covers those same paths on main PRs and pushes, as well as pushes to the proposal branch. Main CI retains all pushes to main and coordination/**, including migration-only changes, so the release coordinator can obtain its required ci.yml push result for the exact main SHA. The existing job bodies, branch filters and unrelated source coverage remain intact. The legacy jobs are not marked as successfully executed when path filters avoid them.

Exact legacy job-body comparison was a one-time migration check. Ongoing contract tests protect branch triggers, required job identities, core release checks, and exact migration-path coverage while allowing routine action-pin and comment updates, including the repository's weekly Dependabot maintenance.

The product's legacy full CI remains available only by explicit manual dispatch and is labeled accordingly. A separate Maintenance validation workflow runs on the two permitted product push branches and same-repository PRs from the named #94 maintenance head; it provides ordinary builds, selected Linux/Windows regressions, static linkage and source inventories. Differently named future PR heads are outside this automatic maintenance scope. It does not claim the entire legacy suite or game/runtime acceptance. This migration does not call vulnerability-reproduction or credential-exercise workflows.

The isolated verification branch has no product manifest at its root. It carries a hash-checked inert bundle, restores the exact reviewed product and generates a snapshot with controller and product identities separately recorded. Its output is explicitly isolated-pilot and cannot be posted by the production writer.

## Deployment order and stop conditions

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
