# Candidate verifier handoff contract

The coordinator selects the legacy verifier contract explicitly in
`release/legacy-verifier-contract.json`. Its revision and SHA-256 identify the
exact bytes of `release/verifier-contracts/legacy-r<revision>.json`. The record
contains a source commit for provenance and the full SHA-256 map for the paths
required by its revision. Revision 1 retains its historical 49-path set.
Revision 2 retains its 53-path set, adding `Build-Windows.bat`,
`scripts/local_build.py`, `tests/test_local_build.py` and
`tests/test_posix_runtime_ownership.py`; the Windows entrypoint
regression module was already included. Historical revision 1 remains readable
without rewriting its record. The exporter uses the requested revision's path
set, and comparison with a selected revision 2 also binds the four new files.
The reader rejects missing
or additional paths, duplicate keys, malformed hashes and a mismatched revision.
Neither the source commit's continued availability nor a product's own checksum
manifest supplies the contract at verification time: the full digest map is
retained in coordinator history.

UTC review follow-up round 2 explicitly selects revision 2 from source commit
`4eceeb5a1ce846e924f9537f20319a2c21f3c643`. The retained record's SHA-256 is
`129597aed71e10a9eafad600d1d30d5792ebd628637297b5bcfc544c38384b34`.
Its 53-file comparison includes the local-build entrypoint, publication and
recovery helper, and POSIX process-ownership controls. The revision 1 record
and its historical 49-file digest map remain byte-for-byte unchanged.

Every active candidate pin must match the selected revision. The mandatory live
maintenance prerequisite compares every fetched legacy maintenance source with
the same map, including groups outside a selected release plan. Retaining
filenames or updating only a product's hash manifest is insufficient. Historical
integration, audit and handover pins retain their provenance and ancestry role;
their older verifier bytes do not freeze the current contract. Final handoff
does not select a different baseline, and retired candidate source bytes are
not read. Unrelated maintenance commits may advance without changing the map.

A shared verifier fix requires a separate coordinator contract revision. Prepare
the new record from the exact local Git commit containing every required path:

```sh
python3 scripts/export_legacy_verifier_contract.py --repo <source-repository> \
  --source-commit <full-commit-sha> --revision <next-revision> \
  --output-root <coordinator-checkout>
```

The exporter performs no network access or product-code execution, ignores Git
replacement objects, requires regular committed files, and refuses to overwrite
an existing revision. It removes inherited repository selectors such as
`GIT_DIR`, `GIT_WORK_TREE`, alternate object stores and injected Git configuration
before inspecting the explicitly selected repository. `GIT_NO_LAZY_FETCH=1`
and a transport deny list prevent a partial clone from fetching missing objects
during inspection; a missing required blob fails the export. It writes the new
record and prints a selection object;
it does not activate it, change Git refs, or publish anything. Review the source,
new record and all affected candidate/maintenance updates, retain the preceding
revision records, and explicitly update `release/legacy-verifier-contract.json`
in the coordinator change. A stale active candidate or live legacy source still
fails the new revision. Changing the required path set also requires an explicit
checker change. The record and digest prove the selected contents, not human
approval, security clearance or runtime acceptance; preservation of earlier
records is part of the reviewed update process, not a temporal immutability
claim against authorized coordinator edits.

Publishing binds the maintenance prerequisite to the strict release plan.
The fetched immutable commit must equal the selected plan commit before its
ancestry, metadata and verifier contents are inspected; every inspection uses
that same commit. A later branch-head check cannot substitute a newer,
unchecked commit. General maintenance CI remains independent of release-plan
admission and can inspect an advancing live branch without selecting it for a
release.

Shared-copy comparison uses `--fetch-missing` only to obtain missing pinned
verifier objects. Monitoring ancestry is a separate mandatory hosted check:
`check_candidate_monitoring_ancestry.py --fetch-missing --full-history`.
It first uses complete history already present in the selected repository, then
fetches the reachable monitored history into an isolated temporary repository.
The selected checkout is unchanged. Standalone callers may instead use the
bounded default `--depth 64` or an explicit depth. An unavailable origin or a
fixed fallback depth cannot discard a local proof; missing or divergent history
still fails unless the requested fetch establishes the required ancestry.

Prepare a durable historical ancestry proof while the full candidate graph is
still available, before manually merging, deleting the candidate ref or
activating its handoff:

```sh
python3 scripts/check_candidate_monitoring_ancestry.py \
  --repo <retained-full-repository> --group <group> \
  --export-proof docs/candidate-ancestry-proofs/<group>.json
```

The export can additionally use `--fetch-missing --full-history` while the
remote graph remains reachable. It never overwrites an existing proof or changes
lifecycle metadata. The exporter checks each commit object's size before reading
it and reserves its encoded JSON size before retaining it. The 16 MiB serialized
proof limit therefore also bounds collection, rather than being checked only
after the complete archive has been assembled. Both exporters write and sync a
unique temporary file in the destination directory, close it, and atomically
create the final name without replacement. A confirmed successful hard link is
the publication commit point. The normal stdout reference and digest keep their
existing schema; a separate stderr status reports the retained staging name and
does not claim that staging cleanup completed.

Both successful and failed exports retain their temporary names. Portable
pathname APIs cannot unlink only the originally created file atomically with an
identity check, so these commands do not attempt that cleanup. A write, flush,
fsync or close failure prevents this invocation from attempting publication and
preserves the original error, including any secondary close failure. It does
not establish that an independently existing final name is absent. An exception
after link initiation leaves the publication outcome unknown: the final name
may already exist. Preserve the reported names and verify the source-bound
record before any owner-directed reconciliation; do not automatically delete,
overwrite or retry an uncertain publication. A retained staging path alone is
not authority to delete or reuse whatever currently occupies that path.

A secondary stderr failure does not replace a committed publication or the
original export error. These observations do not prove power-loss durability of
directory metadata or isolation from other code running under the same account.
Filesystems without same-directory hard-link publication still fail closed.

Before the manual merge or deletion boundary, add `prepared_ancestry_proof` to
the active group's transition row with exactly `path`, `sha256` and
`candidate_head`. Use the export's output digest and candidate head. Commit the
proof and its metadata in the coordinator, then run the explicit readiness gate
from that coordinator checkout:

```sh
python3 scripts/check_candidate_monitoring_ancestry.py \
  --repo <retained-full-repository> --group <group> \
  --check-handoff-ready
```

If live history needs retrieval, add `--fetch-missing --full-history`. The gate
first proves the active candidate's ancestry using Git, then verifies the raw
commit archive and its current-head binding. It requires the proof, historical
authority snapshot, transition metadata, candidate evidence and maintenance
registry to match their committed bytes at the reported coordinator commit.
It resolves that immutable commit once and reads bounded regular Git blobs
from its tree. The proof digest, parent witnesses, historical authority,
transition row and active lifecycle are validated from those captured bytes.
The working-tree comparison is an additional uncommitted-change check; a
later pathname read cannot stand in for the bytes validated in the receipt.
Uncommitted preparation, a stale candidate head or missing live ancestry fails.
The receipt identifies both immutable heads and the proof digest, and explicitly
does not authorize a merge or release. If the candidate advances, prepare and
commit a new proof and obtain a new receipt before handoff.

After a separately authorized integration, retain that proof in the reviewed
coordinator handoff and add `ancestry_proof` to the existing transition row with
exactly `path`, `sha256` and `integrated_commit`; the last value must name the
registered successor, including when integration is a squash. Remove the now
consumed preparation pointer. The proof binds the group, ordered historical
pins and handover boundary to raw Git commit objects, whose IDs and parent paths
are verified. Active candidates still require their Git ancestry; a prepared
archive cannot bypass that check. Transitioned or retired groups use the retained
proof without fetching obsolete candidate commits. This proves the historical
candidate chain, not ancestry through a squash, security review or acceptance.
No current candidate is retired merely by adding this mechanism.

Historical identities also have a separate retained authority:
`docs/candidate-monitoring-history-80a6.json` is the exact transition-record blob
`7360b734ad7ef06ae0a57746833032e37637b582` from coordinator source
`80a6411c5dc22ebbc5a6a8ee627631e4a3721e6f`. Its literal Git blob identity is
checked before a prepared or handed-off proof is admitted. All prior named
monitoring pins and `handover_previous_head` must match that snapshot; only the
current `candidate_head` may advance. The existing independently literal CI
expectations for audit, handover, initial remediation and prior review heads
remain in place. Regenerating a valid commit graph and its digest cannot relabel
those historical bounds through a metadata-only change. This is a reviewed
repository policy, not protection against an authorized change that edits the
checker, its independent test expectations and the retained authority together.

Ordinary monitoring CI continues to prove live Git ancestry and does not claim
that pre-handoff archives have been prepared. The ten current round-7 legacy
candidates now have individually exported raw-commit proofs under
`docs/candidate-ancestry-proofs/round7-<group>.json`, with their exact digests and
candidate heads in each transition row's `prepared_ancestry_proof` record. These
archives and references must be committed before the explicit readiness command
can succeed. Its receipt must name the actual published coordinator commit;
ordinary ancestry CI or a local unpublished receipt cannot substitute for it.
Candidate advances invalidate the preparation until a new immutable archive and
current-head reference are committed and checked.

Enforcing the readiness receipt at GitHub's manual merge and branch-deletion
boundary still requires the repository owner's operational policy or
administrator configuration; repository code alone does not impose that UI
boundary. Preparation does not change monitoring lifecycle, integrate a source,
accept a security finding, or authorize a merge or release. This change neither
adjusts protections nor adds an approver requirement, and it never merges,
enables auto-merge or deletes a branch.

The three pre-existing maintenance lines were integrated under an older,
smaller verifier contract. Their historical sources remain independently
checked against that contract and may report pending shared drift. The separate
maintenance proposals carry the newer shared verifier; this policy does not
integrate those proposals or change the protected base branches. Strict shared
verification still fails while required maintenance copies differ.

The transition record retains both the previously audited monitoring head
and the branch head observed at handover. The ancestry check requires both to
precede the selected historical candidate head. Older build, dependency-audit
and runtime reports remain bound to their original commits; a new pin or
contract revision alone is not an audit, a review, or runtime acceptance.

The [historical artifact index](../dependency-evidence/candidate-handover-historical-artifacts.json)
records the source IDs, hosted run and artifact IDs, and verified archive and
report digests for the preceding candidate audit and maintenance proposal
snapshots. Those records are not results for the new heads.

The December 5 review follow-up adds an immutable
`review_followup_previous_head` after the initial remediation in the ordered
ancestry chain. The historical audit/handover bounds use their named fields,
so appending a monitoring phase cannot change what those bounds mean.
The [preceding proposal index](../review-followup-evidence-2026-12-05.json)
retains those thirteen sources and their pending observations byte-for-byte.
Its client-date label remains historical provenance.

The separate [UTC round-2 proposal index](../review-followup-round2-utc.json)
records all thirteen current proposals by exact commit and tree. Each row names
the preceding index's starting baseline, all three follow-up commit generations
with their exact trees and parents, and the current commit's immediate parent
separately. Generation 1 contains the shared remediation; generation 2 corrects
canonical batch-file checksums; generation 3 corrects hosted regression
diagnostic ordering, Windows assumptions and the pinned Fabric error assertion. The ten active
`candidate_head` fields advance to those current sources; every prior named
monitoring bound remains unchanged. The three maintenance proposals remain
separate from their registered integrated base commits.

The new index leaves CI, build, static, real-Mixin, security, rehearsal,
independent-review and runtime-acceptance requirements pending. Hosted results
must name the source they actually inspected; this source update does not
transfer any prior result or authorize a merge or release. The selected-source
registry, retained current-evidence observations, security ledgers and
maintenance registry remain unchanged. The existing strict freshness check
continues to report their drift.

## UTC round-3 proposal identities

The retained [UTC round-3 proposal index](../review-followup-round3-utc.json) names
that round's thirteen proposal commits and trees. The round-2 index above is
retained unchanged as the starting baseline. Every new commit generation has
an explicit parent and UTC commit timestamp. Only the current candidate-head
fields advance in the monitoring registries; the historical audit, handover,
artifact and runtime fields retain their existing identities.

That round selected verifier contract revision 3. Its 63 paths bind the existing
revision-2 paths plus the Gradle argument launcher, private source-input
validation, dependency producer source verifier, their regression controls,
the nested-supervisor control, parsed workflow contract and credential guard.
The record was exported from the exact PR 13 source commit. Revisions 1 and 2
remain unchanged and readable with their original 49-path and 53-path sets.

Dependency production checks out the exact PR head and checks both the actual
checkout SHA and the generated snapshot SHA/ref. The logical PR merge ref in
the snapshot remains event identity; it no longer chooses a synthetic merge
checkout. The isolated consumer still requires the pinned head and tree. Its
policy remains inactive and covers only registered product PR pins. A trusted
default-branch deployment test and equivalent default/maintenance push
coverage are still outstanding.

Current security, rehearsal, graphical, hardware-GPU, multiplayer and
independent-review requirements remain separate. Hosted source observations
must retain their run, attempt, job and artifact identities. These proposal
updates authorize neither a merge nor a release.

## UTC round-4 proposal identities

The retained [UTC round-4 proposal index](../review-followup-round4-utc.json)
binds the published continuation commits and trees. Its starting baselines
are the unchanged round-3 records. Only current candidate-head fields advance
in the monitoring registries; historical artifact hashes, security observations,
handover pins and runtime evidence retain their original source identities.
The actual published parent chain is recorded separately from any locally
tested commit identity with identical tree bytes.

That round selected verifier contract revision 4 with 67 paths. It retains all
revision-3 paths and adds `scripts/select_validated_artifact.py`,
`tests/test_validated_artifact.py`, `tests/test_workflow_contract.py` and
`tests/test_linux_descendant_cleanup.py`. Revisions 1, 2 and 3 remain byte-for-byte
unchanged and readable using their original 49-, 53- and 63-path sets. Contract
export reads exact local Git objects without implicit fetching or replacement
objects; it cannot overwrite an existing record or activate it implicitly.

The isolated consumer selects the current registry in both sparse checkouts.
Its retained manifest allowlists are accompanied by an explicit repository-input
equivalence record; that record is not a fresh hosted graph or security result.
Both policy flags and the literal privileged-job condition remain false, and no
default or maintenance push pin is enrolled. New CI, security, rehearsal and
game-acceptance evidence must identify the final published sources it tested.

## UTC round-5 proposal identities

The retained [UTC round-5 proposal index](../review-followup-round5-utc.json)
advances the thirteen proposal sources from their retained round-4 baselines.
Each intervening commit, parent, tree and UTC timestamp is recorded. Only the
active candidate-head fields advance in the monitoring registries. Historical
audit, artifact and runtime identities remain unchanged, as do the three
registered maintenance integration commits. A maintenance proposal is still
separate from its protected base.

Verifier contract revision 5 binds 70 paths at the current PR 13 source. Its
three additions are `scripts/windows_process_owner.py`,
`tests/test_windows_process_owner.py` and
`tests/test_windows_local_cancellation.py`. The reader retains the exact path
sets for revisions 1, 2, 3 and 4; their records and digests are unchanged. A
current contract cannot omit the Windows owner that now supervises process
creation or the controls proving its cancellation and handle ownership.

The ten new round-5 ancestry proofs preserve the authenticated commit objects
from the round-4 proofs and extend their paths to the current candidate heads.
The round-4 archives remain present. Current `prepared_ancestry_proof` records
bind only the new paths, digests and candidate heads. Explicit readiness must
be checked after these records and proofs are committed, using the actual
published coordinator identity. Preparation still authorizes no merge,
auto-merge, branch deletion, release or monitoring cutover.

The separate round-5 source and inventory record identifies unchanged
resolution inputs and changed producer tooling. Authenticated current hosted
graph records must confirm the retained complete-manifest allowlists; pending
records cannot count as fresh evidence. Observed technical validation results
require a separately hashed record for the exact current source. Those
observations do not transfer older security or game-acceptance results to new sources. The
trusted consumer remains inactive; equivalent monitoring coverage, deployed
lifecycle cases, durable recovery for unconfirmed submission outcomes and
owner activation remain separate requirements.


## Round-6 source and inventory policy

The retained [round-6 registry](../review-followup-round6-utc.json)
binds thirteen proposal heads and trees to their retained round-5 baselines.
Every intervening raw Git commit is authenticated. Verifier contract
revision 6 keeps the same 70 required paths and records their new bytes.
Historical registries, contracts, proofs, pins, and observations keep
their original identities. The ten current ancestry proofs extend the
retained authenticated paths; explicit readiness still requires the
committed, published coordinator source.

The [source and inventory record](../dependency-evidence/review-followup-round6-source-and-inventory.json)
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

The current [round-7 registry](../review-followup-round7-utc.json)
binds thirteen proposal sources to their retained round-6 parents.
Verifier contract revision 7 retains all 70 required paths. Historical
registries, contracts, source proofs and acceptance observations retain
their original identities. Ten authenticated ancestry paths append the
new product commits; readiness requires the published coordinator source.

The [source and inventory record](../dependency-evidence/review-followup-round7-source-and-inventory.json)
compares complete dependency resolution inputs and actual hosted graphs.
Each graph records source, checkout, actual execution interval, artifact
bytes and complete manifest digest. Retained successful jobs projected
into a later attempt are not counted as new executions. The technical
validation record separately identifies all actual platform executions.

Read-only source admission skips unenrolled workflows before artifact
selection. Enrolled failed, stale, forked or malformed runs still enter
the complete validator and fail closed. Scope admission grants no writer
authority. Both policy flags and the privileged workflow condition remain
false, and push enrollment remains empty. Security treatment, installed
game acceptance, durable submission recovery, deployment and exact-head
independent owner acceptance remain separate requirements.
