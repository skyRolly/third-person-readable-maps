# Candidate verifier handoff contract

The legacy candidate verifier includes additional fixture and regression files
that are compared across the active ports. Once a legacy port transitions to
maintenance, its registered source must retain those files and match the same
shared copies. This preserves the candidate checks through the last handoff;
the maintenance release-verifier check enforces the same requirement. Removing
one of these files requires a separately reviewed contract change.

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
