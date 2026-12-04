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

Release eligibility requires a coherent registered legacy contract before the
final handoff: every registered legacy source must already contain the same
shared verifier and additional fixtures as the active candidates. Registered
legacy differences are hard failures in both the comparison and admission
checks, including for groups outside a selected release plan. Once no active
candidate remains, all registered legacy copies must agree. A stale first
registered source therefore cannot be ignored until the baseline switches.
This is an admission prerequisite, not a claim that arbitrary explicit registry
changes preserve an immutable baseline. Historical integration and audit pins
are not rewritten to satisfy it, and retired candidate sources are not read.
Reporting-only drift remains available for the three pre-existing nonlegacy
maintenance lines, which have their separately documented older contract.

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

