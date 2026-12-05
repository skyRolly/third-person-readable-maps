# Inactive isolated dependency submission proposal

This is a reviewable implementation, with local tests and mocked API writes. It
has not submitted a dependency snapshot, changed repository settings, or replaced
existing monitoring. Adding the files to a proposal branch does not activate the
writer. The privileged job has the literal condition `if: ${{ false }}`. The
trusted policy independently sets both `enabled` and
`monitoring_coverage_approved` to `false`. Changing a repository variable or a PR
artifact cannot bypass these guards.

## Purpose and scope

The existing product CI dependency job generates and uploads a graph with a
read-only token, checkout credentials removed, and no GitHub token passed to
Gradle. The separate GitHub-managed Automatic Dependency Submission jobs still
run Gradle while checkout credentials are retained with `Contents: write`.
Successful submission by those jobs does not demonstrate credential misuse, but
their trust boundary is broader than necessary.

This proposal separates untrusted dependency generation from the write-capable
consumer. The consumer runs only trusted code from the default-branch workflow
revision, parses bounded data, and posts the exact JSON bytes it validated. It
never checks out the producer source, restores a producer cache, launches Gradle,
extracts artifact files, follows URLs in the snapshot, or executes artifact code.

The implemented source registry covers reviewed product PR commits. It rejects
unregistered commits, forks, push events, default-branch events, and unsupported
snapshot shapes. Default and maintenance push coverage is deliberately **not
approved**. This proposal therefore cannot replace the managed service yet.
Existing dependency, OSV, and security checks remain required and unchanged.

## Provenance and data checks

The consumer requires a completed `workflow_run` event for the fixed repository
ID and the authenticated CI workflow ID/path. It compares the trigger with a
fresh API run record, including the run attempt, event, branch and source SHA.
The producer source must match a unique record in the trusted coordinator
`docs/review-followup-round3-utc.json` registry and the separately reviewed
inventory policy. The PR must still be open at that source commit in this
repository.

It selects exactly one successful dependency job from the attempt-specific jobs
endpoint. A single checkout command/SHA pair must appear in the job log. The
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
head repository, source SHA and branch. Its creation timestamp must be inside
the selected job interval. An expired artifact, ambiguous graph, absent digest,
missing graph, or stale run attempt fails rather than becoming a successful
no-op. Artifact IDs are chosen once; there is no later unconstrained "latest"
download.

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

Immediately before optional submission, the consumer fetches the PR and then the
run again. An observed new attempt or branch advance fails, including a rerun
that starts during the final PR read. The run read is the last mutable-source
observation before creating the receipt. GitHub does not provide a transaction
linking those reads to the later snapshot POST, so no atomic freshness guarantee
is claimed beyond that observed boundary. The POST uses the same in-memory
JSON byte string that passed all checks, and only the fixed dependency-snapshot
API endpoint is permitted. The receipt records source and checkout commits and
trees, run/attempt/job/artifact identities, all relevant digests, trusted consumer
revision, UTC validation time and `risk_accepted: false`.

API authorization is sent only to the fixed `api.github.com` origin. Artifact
and log redirects use a new HTTPS request without that header; a second redirect
is not followed. The code does not fetch URLs from the untrusted snapshot. No
credentials or signed download URLs are placed in receipts or rejection output.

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

Retained earlier mutation evidence covers the digest, member-set and
duplicate-key checks using otherwise valid data. This follow-up separately
removes the direct-head guard, reorders the final reads, removes the production
redirect handler and moves the inactive guard off the writer job; the relevant
controls must fail. Mutation logs identify the tested revision and remain
supporting local evidence. They do not replace independent review or a hosted
dry run.

## Fresh round-3 producer observations

All thirteen round-3 product proposals completed the read-only dependency job
at the exact source commits in [the current source registry](review-followup-round3-utc.json).
Each hosted log records the same PR-head checkout before generation and after
checking the generated snapshot SHA/ref. The downloaded graph ZIPs matched
their authenticated GitHub SHA-256 digests, and the current inactive policy
pins were recomputed from these complete manifest inventories.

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

## Deliberate activation requirements

1. Independently review the workflow, validator, policy and tests. Keep both
   activation guards false while the proposal is reviewed. The workflow must
   run from a protected, trusted default-branch revision; producer code must
   never supply the validator, policy, registry or action revision.
2. Implement and test registered default-branch and maintenance push sources.
   Reuse the trusted maintenance-target registry and record exact commit/tree
   identities and complete inventory digests. Add negative tests for branch
   advances and source substitution. Inventory every currently monitored branch
   and event; no coverage claim is valid until that comparison is complete.
3. Define how reviewed source and inventory pins are refreshed when branches
   advance. A changed source is currently rejected even if its graph is similar.
   An untrusted producer must not be allowed to authorize its own new pin. A
   rerun must generate a fresh graph in the same successful attempt; reusing an
   older artifact after rerunning only other jobs is intentionally rejected.
4. Run the consumer in validation-only mode on current graphs for every intended
   branch/event. Check the actual checkout tree, source bindings, full package
   and edge inventory, output receipts, and token permissions in hosted logs.
   Test no-graph, failed-producer, fork, retry, cancellation and stale-head paths.
   After the consumer is deliberately installed on the trusted default branch,
   run a hosted validation-only case with a PR base containing coordinator-only
   additions. Confirm that the producer checks out the registered PR head and
   that the snapshot carries its expected SHA and event ref. Local modeling and
   predeployment producer CI are not evidence that this deployed case ran.
5. Check branch protection, rulesets and repository settings with an owner. The
   current connector limitation on settings does not establish that the owner
   lacks permission. Require a trusted environment/reviewer gate for activation
   if repository policy calls for one. Do not grant write permission to Gradle.
6. Only after equivalent monitoring and independent approval, make a deliberate
   reviewed change to the literal workflow guard and policy flags. Observe the
   first real API submission and compare it with the validated receipt and
   expected dependency graph. No real submission has been exercised here.
7. An owner may then change the managed automatic-submission configuration only
   after the replacement's intended branches/events are proven. Preserve
   Dependabot visibility, graph generation, OSV inspection, required checks and
   failure reporting. Do not remove the existing monitoring merely because a
   new workflow file exists. Retain a reviewed rollback plan that restores
   equivalent monitoring without quietly widening the writer's trust boundary.

No step authorizes merging a PR, enabling auto-merge, accepting a vulnerability,
or claiming graphical, hardware-GPU or multiplayer acceptance.
