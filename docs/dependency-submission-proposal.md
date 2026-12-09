# Inactive isolated dependency submission proposal

This is a reviewable implementation, with local tests and mocked API writes. It
has not submitted a dependency snapshot, changed repository settings, or replaced
existing monitoring. Adding the files to a proposal branch does not activate the
writer. The privileged job has the literal condition `if: ${{ false }}`. The
trusted policy independently sets both `enabled` and
`monitoring_coverage_approved` to `false`. Changing a repository variable or a PR
artifact cannot bypass these guards.

## Purpose and scope

The existing product CI dependency job generates a graph, verifies its exact
path, SHA and ref, then uploads it with a read-only token, checkout credentials
removed, and no GitHub token passed to
Gradle. The separate GitHub-managed Automatic Dependency Submission jobs still
run Gradle while checkout credentials are retained with `Contents: write`.
Successful submission by those jobs does not demonstrate credential misuse, but
their trust boundary is broader than necessary.

This proposal separates untrusted dependency generation from the write-capable
consumer. The consumer runs only trusted code from the default-branch workflow
revision, parses bounded data, and posts the exact JSON bytes it validated. It
never checks out the producer source, restores a producer cache, launches Gradle,
extracts artifact files, follows URLs in the snapshot, or executes artifact code.

The populated source registry covers reviewed product PR commits. The consumer
also implements default and maintenance push validation with separate immutable
source/tree/inventory pins and live branch checks. No push source is enrolled in
the committed policy. Unregistered commits, forks, unregistered push sources and
unsupported snapshot shapes are rejected. Default and maintenance push coverage
is deliberately **not approved**. This proposal therefore cannot replace the
managed service yet.
Existing dependency, OSV, and security checks remain required and unchanged.

The trusted `source-scope` job first selects enrolled PR or push families using
the on-disk registry and policy, without creating an API client or reading a
producer artifact. Unenrolled coordination CI and pushes skip `validate-data`.
Admission does not compare source commits, success conclusions or graph
presence: stale heads, failed producers, missing graphs, forks and conflicting
identities on an enrolled source still reach the unchanged full validator and
fail its checks. Either a registered PR number or branch admits the event;
pushes require a separately enrolled branch. This selection is not validation
or authorization to submit. The privileged writer remains literally disabled.

## Provenance and data checks

The consumer requires a completed `workflow_run` event for the fixed repository
ID and the authenticated CI workflow ID/path. It compares the trigger with a
fresh API run record, including the run attempt, its UTC `run_started_at`,
event, branch and source SHA.
The producer source must match a unique record in the trusted coordinator
`docs/review-followup-round8-utc.json` registry and the separately reviewed
inventory policy. The PR must still be open at that source commit in this
repository.

For a push, the source branch must have a separate entry in
`push_inventory_pins`, containing exactly `source_commit`, `source_tree`,
`manifests_digest` and `source_kind`. A `default` entry must name the trusted
default branch. A `maintenance` entry must name a unique branch and the exact
`integrated_commit` in the trusted `release/maintenance-targets.json` registry.
It cannot relabel the default branch. The snapshot must carry that commit and
its full `refs/heads/BRANCH` ref. The consumer reads the branch's Git ref before
artifact inspection and again immediately before its final run-attempt read;
a deleted, advanced, non-commit or differently named ref fails. Proposal PR
pins never authorize their maintenance base branches.

It selects exactly one successful dependency job from the attempt-specific jobs
endpoint. Its UTC execution interval must satisfy
`run_started_at <= job.started_at <= job.completed_at` before logs or artifacts
are read. GitHub can project an earlier successful job into a later attempt
with a new job ID and `run_attempt`, while retaining the earlier execution
times. Matching attempt labels alone therefore cannot establish fresh producer
execution. Captured PR #14 and #17 attempt-2 projections exercise this rejection;
a producer that actually starts in the current interval remains admissible.
A single checkout command/SHA pair must appear in the job log. The
GitHub Git commit API must show that the actual checkout is the pinned product
head and its tree equals the pinned source tree. Synthetic merge checkouts are
rejected, even when an earlier merge happened to have the same tree. A matching
run head alone does not establish this source proof.

Each product's read-only graph job explicitly checks out the pull request head
SHA, or the event SHA for push/manual events. A producer check verifies the actual
HEAD before Gradle and checks it again with the generated snapshot SHA and ref.
The snapshot ref remains the event ref (for PRs, refs/pull/NUMBER/merge); it is not
used as an instruction to check out the synthetic merge. The pinned Gradle action
uses the pull request head SHA with that event ref. This removes reliance on the
PR base tree matching the product tree when base-only files are added. Current
product PRs target maintenance/version branches; installing this consumer on main
alone does not automatically advance those separate base branches.

Exactly one correctly named dependency artifact must belong to the same run,
head repository, source SHA and branch. GitHub retains an earlier graph alongside
a successfully rerun producer's graph, so uniqueness applies within the selected
job's inclusive creation interval. Every dependency-prefixed artifact must have
a valid UTC creation timestamp. Creations strictly before the job are retained
history and are never downloaded; `updated_at` does not make them current. Any
creation after job completion rejects the collection. Zero or multiple current
records, an unexpected dependency-prefixed name in the interval, or two records
at an inclusive boundary all fail. The unique current artifact must still pass
the source, repository, expiry, digest and size checks; an invalid current record
cannot fall back to an earlier one. Artifact IDs are chosen once; there is no
later unconstrained "latest" download. Captured PR #14 and #17 attempt-3
collections cover selection without deleting or filtering historical artifacts.

The ZIP byte count and SHA-256 must match authenticated GitHub artifact metadata.
The archive may contain only the expected JSON entry, with no duplicate or extra
members, links, encryption, or unsupported compression. Both the compressed
download and actual decompression reads have byte limits. No extraction occurs.
JSON must be UTF-8 with no duplicate keys or non-finite numbers. The strict schema
checks the snapshot source/ref, detector, job, UTC timestamp, manifest shape,
versioned Maven package URLs, dependency edges, relationships and scopes. Every
complete manifest, including edges and scopes, must match the reviewed canonical
manifest digest for that exact source. This prevents silently dropping packages
or transferring an inventory approval to another commit.

Immediately before optional submission, the consumer fetches the PR or push
branch and then the run again. An observed new attempt or branch advance fails,
including a rerun that starts during the final source read. The run read is the last mutable-source
observation before creating the receipt. GitHub does not provide a transaction
linking those reads to the later snapshot POST, so no atomic freshness guarantee
is claimed beyond that observed boundary. The POST uses the same in-memory
JSON byte string that passed all checks, and only the fixed dependency-snapshot
API endpoint is permitted. The receipt records source and checkout commits and
trees, run/attempt/job/artifact identities, the attempt start and producer
execution interval, all relevant digests, trusted consumer
revision, UTC validation time and `risk_accepted: false`.

API authorization is sent only to the fixed `api.github.com` origin. Artifact
and log redirects use a new HTTPS request without that header; a second redirect
is not followed. The code does not fetch URLs from the untrusted snapshot. No
credentials or signed download URLs are placed in receipts or rejection output.

## Unconfirmed submission outcome remains an activation gate

The [GitHub dependency submission API documentation](https://docs.github.com/en/rest/dependency-graph/dependency-submission)
describes a create operation returning HTTP 201. It groups snapshots over time
by `job.correlator` and `detector.name`, selecting the latest submission for that
combination. That documented grouping is not an idempotency promise. The page
does not document a request idempotency key or a snapshot reconciliation endpoint
that proves whether an unacknowledged POST committed. The current proposal
therefore does not claim exactly-once remote submission.

The inactive writer now requires an explicitly provisioned local outcome store.
The POSIX implementation uses a private directory, a cross-process file lock
and a SQLite rollback journal with full directory synchronization. It records the
registered repository, source/ref/tree, trusted consumer, producer run/attempt,
job, artifact, validated snapshot digest and length, verifier input digests,
and UTC observations in an `outcome-unknown` reservation before entering
transport. It rechecks the live source and run under the lock. A handled failure
before transport leaves `not-committed` when that terminal state is persisted.
Cancellation or a failed state write can leave `outcome-unknown` even when no
POST started. A documented HTTP 201 response with a positive submission ID and
`SUCCESS` is `committed`. A lost, interrupted or invalid response retains the
durable `outcome-unknown` reservation. When the remote result is known, handled
local store or receipt errors report `committed`, the submission ID, and the
request digest. Abrupt process exit or cancellation can leave a durable row
without a receipt or diagnostic. A same-source recheck that reaches the store
and finds an earlier reservation reports its stored request digest.

The store serializes submission and reconciliation for this repository and
blocks a new request while any unknown reservation remains. An exact committed
request can replay its existing result without another POST. A different
attempt for the same source/ref cannot replace its record. Records remain
available for audit and a fixed row/page budget stops new work when full.
Before a new reservation commits, SQLite must have at least 512 pages available
within the 8,192-page budget for its terminal update, counting reusable free
pages. The unknown-reservation fence prevents other admissions from consuming
that space. The budget does not guarantee host filesystem capacity or recover
store writes interrupted by an I/O failure. Existing exact replay, receipt
recovery and reconciliation remain available at the admission limit.
There is no automatic pruning or retry. A state file in an ephemeral runner
directory does not meet the durability requirement.

When a committed receipt could not be written, use the exact request digest
from the receipt diagnostic to recover the recorded outcome from the protected
store. If interruption left no diagnostic, the authorized store operator must
first open the existing `publication.sqlite3` database read-only and locate the
`committed` reservation in `outcomes`. Match the `source_ref` and `source_sha`
inside its stored `request` JSON, or the exact `producer_run_id` and
`run_attempt`, and obtain that row's `request_digest`. Require an unambiguous
matching reservation; do not alter the row, replace the store, or rerun
publication to discover the digest. The following recovery command validates
the stored request bytes against that digest and needs no producer artifact:

```sh
python3 -I -S scripts/submit_dependency_snapshot.py \
  --recover-receipt "$REQUEST_DIGEST" \
  --outcome-store /absolute/protected/publication-store \
  --receipt /absolute/recovery/receipt.json
```

The command reads the existing store through a read-only database connection.
It checks the digest of the original request bytes, and writes a `recovered`
receipt containing that request and the recorded submission ID and timestamps.
Recovery works after the original producer artifact expires and uses no API
client, workflow event, or current source selection. New requests bind the
validator source and the exact policy, source registry, and maintenance registry
bytes read during validation. Older requests that predate these four digests
retain that provenance gap when recovered. Unknown outcomes and
commit confirmations that could not be persisted still require reconciliation.
New publications remain subject to the live source and artifact checks.

If SQLite reports `SQLITE_READONLY_ROLLBACK`, an interrupted transaction has
left rollback work that a read-only connection cannot perform. Receipt recovery
reports this condition specifically and never upgrades its connection to write
access. The protected store operator must pause competing service operations,
retain the database and journal together, and acquire the existing store lock
through `PublicationOutcomeStore.exclusive()`. Under that lock, open the same
existing database with SQLite `mode=rw`, disable trusted schema, and read its
schema and application identity so SQLite can complete its own rollback.
Close the connection before releasing the lock, then repeat the ordinary
read-only receipt recovery and verify the original request digest and outcome.
Do not initialize a replacement store, issue outcome updates, remove a journal,
resend a snapshot, or infer a new terminal outcome from this maintenance step.
An unexpected store identity or another SQLite error remains a refusal for
operator investigation. SQLite documents the
[read-only rollback result](https://sqlite.org/rescode.html#readonly_rollback)
and [hot-journal recovery](https://sqlite.org/lockingv3.html#dealing_with_hot_journals).

Submitted and recovered receipts require an absolute output path outside the
protected store, with a canonical POSIX parent directory owned by the service
account and not writable by other users. Ancestors must satisfy the same
trusted-owner or sticky-directory boundary used for the store. Receipt bytes
are written to an exclusively created, non-link staging file, synchronized,
and replaced through the already-open directory descriptor. An existing final
link or hard link is never followed for a write. Directory metadata is then
synchronized. A handled failure still reports the known committed submission
and request identity; unconfirmed staging names are retained for the operator.
This protects against other local users, not another process with the same
service identity or elevated privilege. It does not provision independent
ownership or extend publication support to Windows.

The reconciliation method requires a trusted authentication provider and a
detached proof over a domain-separated statement naming the exact reservation
digest, repository, terminal outcome, remote evidence digest and UTC observation.
The authority must separately establish the meaning of the referenced remote
evidence. A valid authenticator alone cannot turn an absent observation into
proof of noncommitment. A modelled authority and mock transport exercise replay,
concurrency, interruption, stale source and storage failure locally. Production
still requires a single protected account and persistent local storage across
writers, an independently authenticated reconciliation authority with sufficient
remote evidence, a retention/restore procedure that cannot discard an unknown
reservation, and hosted failure controls. The workflow has no store deployment
or reconciliation provider. Both policy flags, empty push enrollment and the
literal writer guard retain their inactive settings.

## Review and local validation

Run from the repository root:

```sh
python -m unittest discover -s tests -p test_dependency_submission.py -v
```

The tests use the actual digest-verified PR13 hosted graph from CI run
`47452157546`, dependency job `145456414073`, attempt 1. The fixture contains
selected authenticated API metadata, the historical merge checkout command output,
and the original artifact encoded as base64. The positive test models the new
direct-head checkout without rewriting that retained historical fixture; separate
negative controls reject both same-tree and base-divergent merge checkouts. The
consumer environment and direct-head checkout in this fixture are synthetic.
The companion round-2 policy fixture retains that graph's reviewed inventory
pins; a separate test binds the current policy to every current proposal source.
The test does not imply that the consumer has been deployed or that a newer run
attempt should accept an old artifact. The fake API records all POST attempts;
there is no live submission.

The negative controls cover source and checkout substitution, wrong repository
or workflow, incomplete/failed/stale attempts, missing or duplicate artifacts,
incorrect digests, ZIP path/link/member violations, bounded reads, duplicate
JSON keys, unsupported nodes and edges, incomplete or altered inventories, late
source changes, inactive policy, token isolation and fixed-endpoint writes.
The mock positive submission proves that the checked JSON bytes are sent once
without re-downloading.

Push controls derive explicitly synthetic default and maintenance events and
snapshots from the retained PR fixture. They check exact source admission,
maintenance registration, full ref identity, final branch and run freshness,
and submission of the same validated bytes. These controls are not hosted push
observations. A separate integration control creates real local Git repositories
and applies both workflow sparse-checkout selections. It runs the actual consumer
CLI through input loading to the unchanged disabled submission gate. A stale
registry selection fails this control even when the older registry is still
present in Git. No API client is created in that test.

Retained earlier mutation evidence covers the digest, member-set and
duplicate-key checks using otherwise valid data. This follow-up separately
removes the direct-head guard, reorders the final reads, removes the production
redirect handler and moves the inactive guard off the writer job; the relevant
controls must fail. Mutation logs identify the tested revision and remain
supporting local evidence. They do not replace independent review or a hosted
dry run.

## Retained round-3 producer observations

All thirteen round-3 product proposals completed the read-only dependency job
at the exact source commits in [the retained round-3 registry](review-followup-round3-utc.json).
Each hosted log records the same PR-head checkout before generation and after
checking the generated snapshot SHA/ref. The downloaded graph ZIPs matched
their authenticated GitHub SHA-256 digests, and that round's inactive policy
pins were recomputed from these complete manifest inventories. The retained
policy bytes are in `tests/fixtures/dependency-submission-policy-round3.json`.

| PR | CI run, attempt 1 | Dependency job | Graph artifact |
| --- | --- | --- | --- |
| #13 | [47481877742](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481877742) | 145554466840 | 15916477186 |
| #14 | [47481904461](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481904461) | 145554552974 | 15916392387 |
| #16 | [47481937516](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481937516) | 145554659035 | 15916686748 |
| #17 | [47481943771](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481943771) | 145554678681 | 15916173836 |
| #18 | [47481951516](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481951516) | 145554703278 | 15917015726 |
| #19 | [47481956889](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481956889) | 145554720837 | 15916626937 |
| #20 | [47481961849](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481961849) | 145554737074 | 15917120267 |
| #21 | [47481968784](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481968784) | 145554760033 | 15917376738 |
| #22 | [47481990637](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481990637) | 145554822433 | 15916294271 |
| #23 | [47481996294](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47481996294) | 145554839839 | 15916766669 |
| #92 | [47482001404](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47482001404) | 145554854764 | 15917000975 |
| #93 | [47482008448](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47482008448) | 145554877301 | 15916219366 |
| #94 | [47482013203](https://github.com/skyRolly/third-person-readable-maps/actions/runs/47482013203) | 145554893036 | 15917100696 |

These are producer observations on unmerged proposal heads. They do not show
that the trusted consumer was deployed, that a live snapshot POST succeeded,
or that default/maintenance push coverage exists. The post-deployment hosted
base-addition case below remains pending. A successful graph job also does not
establish completion of the other CI jobs or security acceptance.

## Retained round-4 source and inventory policy

The retained source registry for [round 4](review-followup-round4-utc.json)
names the published proposal commits and trees. Earlier source registries,
producer observations, security scans and verifier contract revisions remain
historical; updating a current pin does not turn them into evidence for the new
commit. That round's 67-path verifier contract adds the validated-artifact
selector and its control, the explicit workflow-control tests, and the Linux
descendant-cleanup controls to the retained revision-3 path set.

The inactive inventory policy retains the reviewed round-3 manifest digests as
expected allowlists only. The
[repository-input equivalence record](dependency-evidence/review-followup-round4-inventory-equivalence.json)
binds each old and new source tree, the exact unchanged dependency inputs and
the unchanged dependency-producing job definition. Where publication has a
different commit identity from the locally tested source, the record identifies
both and requires equal Git trees. This supports retaining the expected
inventory without claiming a fresh graph observation or a fresh security scan.
The consumer still independently checks each new graph's complete manifest
digest against that expected allowlist; any difference rejects the artifact.
Authenticated hosted graphs at the final published commits must be recorded
separately before they can establish fresh producer observations.

Both policy activation flags and the workflow's literal writer condition remain
false. The new source selection enrolls no default or maintenance push source
and grants no security acceptance, merge permission or release authorization.

## Round-5 source and inventory policy

The retained [round-5 registry](review-followup-round5-utc.json) records all
thirteen proposal heads and trees, their unchanged round-4 baselines, and every
intervening commit with its actual parent. The selected verifier contract is
revision 5 with 70 paths. It preserves the earlier 67-path requirement and adds
the Windows process-owner helper and the Windows ownership and cancellation
regression modules. Historical registries, contracts, policies, proofs, artifact
hashes and security observations retain their original identities.

The [source and inventory record](dependency-evidence/review-followup-round5-source-and-inventory.json)
distinguishes unchanged dependency resolution inputs from changed producer
controls. Workflow tooling is loaded from the workflow revision outside the
exact-head project checkout. The source verifier now supports fork repository
identity and manual branch/tag events. Snapshot generation is followed by exact
output-path, SHA and ref checks before the separate success-only upload. These
workflow and verifier bytes changed; the record does not call them unchanged.

Authenticated hosted producer observations are separate records within that
file. An observation must bind the current source and tree, actual checkout,
successful job execution interval, artifact identity/size/digest, snapshot bytes
and complete manifest digest. A pending graph record is not a current observation.
Each observed inventory must match the retained expected allowlist. Technical
CI/build/static/Mixin results enter the registry only through separately hashed,
source-bound validation records; they do not inherit an earlier source's result.
These producer observations do not establish deployment or activation of the
trusted consumer, fresh security clearance, or installed-game acceptance. Both
policy flags and the literal writer guard remain false, and push enrollment
remains empty.

## Deliberate activation requirements

1. Independently review the workflow, validator, policy and tests. Keep both
   activation guards false while the proposal is reviewed. The workflow must
   run from a protected, trusted default-branch revision; producer code must
   never supply the validator, policy, registry or action revision.
2. Enroll and host-test registered default-branch and maintenance push sources
   using the implemented push validator. Record exact commit/tree identities and
   complete inventory digests from authenticated producer jobs, with independent
   review of each pin. The current `main` tree is a coordination repository: its
   CI has no `Resolve and inspect dependency graph` job and no product Gradle
   settings file. A default-branch producer or an explicitly reviewed exclusion
   is needed before claiming equivalent coverage. The three integrated
   maintenance branches need their own current-source push evidence; product PR
   graphs do not supply it. Inventory every currently monitored branch and event;
   no coverage claim is valid until that comparison is complete.
3. Define how reviewed source and inventory pins are refreshed when branches
   advance. A changed source is currently rejected even if its graph is similar.
   An untrusted producer must not be allowed to authorize its own new pin. A
   rerun must generate a fresh graph in the same successful attempt; reusing an
   older artifact after rerunning only other jobs is intentionally rejected.
   A pin refresh is a separate reviewed coordinator change: retain the old source
   and evidence, validate the new run/attempt/job/checkout/artifact identities,
   compare the complete canonical package/edge inventory, bind the new immutable
   source and tree, and update only that source's policy entry. Maintenance pin
   refresh also requires the matching registered integrated commit. Neither a
   producer artifact nor a workflow input may supply or update policy bytes.
4. Run the consumer in validation-only mode on current graphs for every intended
   branch/event. Check the actual checkout tree, source bindings, full package
   and edge inventory, output receipts, and token permissions in hosted logs.
   Test no-graph, failed-producer, fork, retry, cancellation and stale-head paths.
   After the consumer is deliberately installed on the trusted default branch,
   run a hosted validation-only case with a PR base containing coordinator-only
   additions. Confirm that the producer checks out the registered PR head and
   that the snapshot carries its expected SHA and event ref. Local modeling and
   predeployment producer CI are not evidence that this deployed case ran.
5. Complete the owner-reviewed unconfirmed-outcome procedure above. Prove durable
   records and hosted accept-then-drop-response and receipt-write-failure cases
   before enabling writes. Missing acknowledgment must not trigger a blind retry.
6. Check branch protection, rulesets and repository settings with an owner. The
   current connector limitation on settings does not establish that the owner
   lacks permission. Require a trusted environment/reviewer gate for activation
   if repository policy calls for one. Do not grant write permission to Gradle.
7. Only after equivalent monitoring and independent approval, make a deliberate
   reviewed change to the literal workflow guard and policy flags. Observe the
   first real API submission and compare it with the validated receipt and
   expected dependency graph. No real submission has been exercised here.
8. An owner may then change the managed automatic-submission configuration only
   after the replacement's intended branches/events are proven. Preserve
   Dependabot visibility, graph generation, OSV inspection, required checks and
   failure reporting. Do not remove the existing monitoring merely because a
   new workflow file exists. Retain a reviewed rollback plan that restores
   equivalent monitoring without quietly widening the writer's trust boundary.

No step authorizes merging a PR, enabling auto-merge, accepting a vulnerability,
or claiming graphical, hardware-GPU or multiplayer acceptance.

## Round-6 source and inventory policy

The retained [round-6 registry](review-followup-round6-utc.json)
binds thirteen proposal heads and trees to their retained round-5 baselines.
Every intervening raw Git commit is authenticated. Verifier contract
revision 6 keeps the same 70 required paths and records their new bytes.
Historical registries, contracts, proofs, pins, and observations keep
their original identities. The ten current ancestry proofs extend the
retained authenticated paths; explicit readiness still requires the
committed, published coordinator source.

The [source and inventory record](dependency-evidence/review-followup-round6-source-and-inventory.json)
compares complete resolution inputs and identifies producer controls
separately. Every current hosted graph names its actual source, checkout,
successful execution interval, artifact bytes, and complete manifest
digest. Reused successful jobs in later attempts are not new executions.
Technical validation, if present, has its own exact-source record.

These observations grant no security clearance, installed-game acceptance,
independent approval, submission authorization, or release permission.
Both writer policy flags and the privileged workflow condition remain
false; default and maintenance push enrollment remains empty.

## Round-7 source and inventory policy

The retained [round-7 registry](review-followup-round7-utc.json)
binds thirteen proposal sources to their retained round-6 parents.
Verifier contract revision 7 retains all 70 required paths. Historical
registries, contracts, source proofs and acceptance observations retain
their original identities. Ten authenticated ancestry paths append the
new product commits; readiness requires the published coordinator source.

The [source and inventory record](dependency-evidence/review-followup-round7-source-and-inventory.json)
compares complete dependency resolution inputs and actual hosted graphs.
Each graph records source, checkout, actual execution interval, artifact
bytes and complete manifest digest. Retained successful jobs projected
into a later attempt are not counted as new executions. The technical
validation record separately identifies all actual platform executions.
The [retained-observation archive](dependency-evidence/round7-retained-observations.md)
provides the exact metadata, artifact, snapshot and log bytes for all thirteen
entries, with a capture-path manifest and independent digest checks available
from a fresh checkout.

Read-only source admission skips unenrolled workflows before artifact
selection. Enrolled sources still enter the complete validator. It requires
a completed producer run and a successful dependency graph job in the accepted
actual attempt; a failure in an unrelated job does not reject that graph.
A validation receipt therefore does not establish that the complete CI run
passed. Stale, forked or malformed source evidence, failed graph jobs and
missing or invalid graphs fail closed. Scope admission grants no writer
authority. Both policy flags and the privileged workflow condition remain
false, and push enrollment remains empty. Security treatment, installed
game acceptance, durable submission recovery, deployment and exact-head
independent owner acceptance remain separate requirements.
