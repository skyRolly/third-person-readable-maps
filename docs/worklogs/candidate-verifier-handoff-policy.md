# Candidate verifier handoff contract

The coordinator selects the legacy verifier contract explicitly in
`release/legacy-verifier-contract.json`. Its revision and SHA-256 identify the
exact bytes of `release/verifier-contracts/legacy-r<revision>.json`. The record
contains a source commit for provenance and the full SHA-256 map for all 49
required shared verifier and legacy fixture paths. The reader rejects missing
or additional paths, duplicate keys, malformed hashes and a mismatched revision.
Neither the source commit's continued availability nor a product's own checksum
manifest supplies the contract at verification time: the full digest map is
retained in coordinator history.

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
an existing revision. It writes the new record and prints a selection object;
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
still available, before deleting the candidate ref or activating its handoff:

```sh
python3 scripts/check_candidate_monitoring_ancestry.py \
  --repo <retained-full-repository> --group <group> \
  --export-proof docs/candidate-ancestry-proofs/<group>.json
```

The export can additionally use `--fetch-missing --full-history` while the
remote graph remains reachable. It never overwrites an existing proof or changes
lifecycle metadata. Retain the proof in the reviewed coordinator handoff and add
`ancestry_proof` to that group's existing transition row with `path`, `sha256`
and `integrated_commit`; the last value must name the registered successor,
including when the integration is a squash. The proof binds the group, ordered
historical pins and handover boundary to raw Git commit objects, whose IDs and
parent paths are verified. Active candidates still require their Git ancestry;
a prepared archive cannot bypass that check. Transitioned or retired groups
use the retained proof without fetching obsolete candidate commits. This proves
the historical candidate chain, not ancestry through a squash, security review
or acceptance. No current candidate is retired merely by adding this mechanism.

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
The [follow-up proposal index](../review-followup-evidence-2026-12-05.json)
binds all thirteen new proposal heads to pending build, static, real-Mixin,
security, rehearsal, independent-review and runtime-acceptance requirements.
The retained selected-source registry and its historical observations remain
unchanged; the existing strict freshness check continues to report their drift.

