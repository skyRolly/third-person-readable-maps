# Candidate verifier handoff contract

The legacy candidate verifier includes additional fixture and regression files
that are compared across the active ports. Once a legacy port transitions to
maintenance, its registered source must retain those files and match the same
shared copies. This preserves the candidate checks through the last handoff;
the maintenance release-verifier check enforces the same requirement. Removing
one of these files requires a separately reviewed contract change.

The live release prerequisite compares the full legacy verifier and fixture
contents at the fetched branch commit with the same canonical baseline used by
the candidate comparison. Retaining filenames or changing a product's own hash
manifest is insufficient. Active candidate pins supply that baseline until
the final handoff, after which a registered legacy maintenance source supplies
it. Unrelated maintenance changes may advance without changing this contract.

Publishing binds the maintenance prerequisite to the strict release plan.
The fetched immutable commit must equal the selected plan commit before its
ancestry, metadata and verifier contents are inspected; every inspection uses
that same commit. A later branch-head check cannot substitute a newer,
unchecked commit. General maintenance CI remains independent of release-plan
admission and can inspect an advancing live branch without selecting it for a
release.

The combined shared-copy and monitoring-ancestry check uses complete history
already present in the selected repository before fetching missing ancestry.
An unavailable origin or a fixed fallback fetch depth cannot discard a local
proof. Missing or divergent history still fails unless the bounded fetch
establishes the required ancestry.

The three pre-existing maintenance lines were integrated under an older,
smaller verifier contract. Their historical sources remain independently
checked against that contract and may report pending shared drift. The separate
maintenance proposals carry the newer shared verifier; this policy does not
integrate those proposals or change the protected base branches. Strict shared
verification still fails while required maintenance copies differ.

The transition record retains both the previously audited monitoring head
and the branch head observed at handover. The ancestry check requires both to
precede the newly selected candidate head. Older build, dependency-audit and
runtime reports remain bound to their original commits; a new pin alone is not
an audit, a review, or runtime acceptance.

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

