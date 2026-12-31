# Map backing update on maintenance branches

Observed on 2026-12-29 UTC.
Each row refers to an actual owner merge and a completed push attempt.
Both platform jobs produced identical JARs matching the reviewed product.
The graph job also succeeded. The PR-only integration matrix is skipped on pushes.

| Minecraft | Owner PR | Commit | Full push | Producer | Acceptance |
| --- | --- | --- | --- | --- | --- |
| 1.21.11 | [#230](https://github.com/skyRolly/third-person-readable-maps/pull/230) | [7349fa8b7dd2](https://github.com/skyRolly/third-person-readable-maps/commit/7349fa8b7dd2560bcf26f0ce5490c230f67f725a) | [52572818786 attempt 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52572818786) | [52572818964](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52572818964/job/162669086230) | [141704394](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52573079647/job/162670204301) |
| 26.1-26.2 | [#232](https://github.com/skyRolly/third-person-readable-maps/pull/232) | [25db5733ffe0](https://github.com/skyRolly/third-person-readable-maps/commit/25db5733ffe0535defa964971856ef87cc2de348) | [52572887550 attempt 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52572887550) | [52572887552](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52572887552/job/162669321174) | [141704400](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52573061067/job/162670206818) |
| 26.3 | [#231](https://github.com/skyRolly/third-person-readable-maps/pull/231) | [8eaa5b28e815](https://github.com/skyRolly/third-person-readable-maps/commit/8eaa5b28e8155fac63f42dbba40b302f7add24e5) | [52572911660 attempt 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52572911660) | [52572911529](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52572911529/job/162669405860) | [141704450](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52573114194/job/162670343960) |

## Scope

The [transition](transition.json) pins the preceding selection, commit
payloads and current indices. The original reports and logs remain at
their earlier paths. The ten other sources retain their selected jobs,
artifact hashes, adjacent-version controls and transition monitoring.
The [entrypoint fixtures](entrypoints.json) are separate offline Linux
executions at these three commits. None is an installed game session.

The [producer records](trusted-receipts.json) include separate bounded
validation on Linux and Windows. The submission service explicitly states
that non-default branch snapshots do not update repository dependency
results. The submission IDs do not prove indexing or security acceptance.

The three new entries in [audits.json](audits.json) are resolution records.
They bind exact snapshots, wrapper and build log excerpts, original log
digests, and package lists for the declared launcher versions. No new
advisory result is asserted. The earlier audit reports still identify
the findings that a reviewed follow-up must address. The approved
Gradle tool review, runtime acceptance and non-publishing rehearsal
remain separate requirements. This record grants no release authority.

Run the following from the coordination checkout.

    python3 scripts/validate_current_evidence.py
    python3 scripts/validate_current_evidence.py --require-complete

The first command checks consistency. The second must still fail while
requirements remain open. Neither command runs a security experiment.
