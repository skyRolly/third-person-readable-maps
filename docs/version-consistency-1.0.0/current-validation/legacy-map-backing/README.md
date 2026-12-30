# Map distance correction across maintenance branches

Recorded on 2026-12-30 UTC. Each row links an owner merge to its push
workflow. Both builds and the graph job passed in the same attempt.
Linux and Windows produced identical JARs matching the reviewed products.
Integration-only jobs are skipped on a push. [26.3](../map-backing-2026-12-29/README.md)
retains its previous build, sources and inventory.

| Group | Versions | Owner PR | Commit | Push and attempt | Inventory job or submission |
| --- | ---: | --- | --- | --- | --- |
| 1.14-1.14.4 | 5 | [#233](https://github.com/skyRolly/third-person-readable-maps/pull/233) | [e4c8e4d3d067](https://github.com/skyRolly/third-person-readable-maps/commit/e4c8e4d3d06702aea9cd87848514ff3a96cdd2fd) | [52651384183 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651384183) | [Read-only job 162964784488](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52659742487/job/162964784488) |
| 1.15-1.16.5 | 9 | [#234](https://github.com/skyRolly/third-person-readable-maps/pull/234) | [1f8a7c99bf4b](https://github.com/skyRolly/third-person-readable-maps/commit/1f8a7c99bf4ba5045ee97bc6952b724edddca97d) | [52651404729 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651404729) | [Read-only job 162961397327](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52658716865/job/162961397327) |
| 1.21-1.21.1 | 2 | [#235](https://github.com/skyRolly/third-person-readable-maps/pull/235) | [ce3065264df0](https://github.com/skyRolly/third-person-readable-maps/commit/ce3065264df007bb0161fe49bf9833557be480d0) | [52651509776 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651509776) | [Read-only job 162964784584](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52659742487/job/162964784584) |
| 1.17-1.19.2 | 8 | [#236](https://github.com/skyRolly/third-person-readable-maps/pull/236) | [ee7551c037af](https://github.com/skyRolly/third-person-readable-maps/commit/ee7551c037aff7fdda5da9e65e0c155954e345d6) | [52651440271 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651440271) | [Read-only job 162974876434](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52662745728/job/162974876434) |
| 1.19.3 | 1 | [#237](https://github.com/skyRolly/third-person-readable-maps/pull/237) | [8de361727ad8](https://github.com/skyRolly/third-person-readable-maps/commit/8de361727ad810b159e9b46cd77cac34facef864) | [52651456151 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651456151) | [Read-only job 162961397724](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52658716865/job/162961397724) |
| 1.19.4-1.20.4 | 6 | [#238](https://github.com/skyRolly/third-person-readable-maps/pull/238) | [6f563d66107b](https://github.com/skyRolly/third-person-readable-maps/commit/6f563d66107b688427bb2e6f7450d9d1e78586b7) | [52651472794 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651472794) | [Read-only job 162964784537](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52659742487/job/162964784537) |
| 1.20.5-1.20.6 | 2 | [#239](https://github.com/skyRolly/third-person-readable-maps/pull/239) | [8b78419d5ccf](https://github.com/skyRolly/third-person-readable-maps/commit/8b78419d5ccf901e115aec7b751f38f5b5a9c3bb) | [52651488466 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651488466) | [Read-only job 162964784019](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52659742487/job/162964784019) |
| 1.21.2-1.21.3 | 2 | [#240](https://github.com/skyRolly/third-person-readable-maps/pull/240) | [717e5427f695](https://github.com/skyRolly/third-person-readable-maps/commit/717e5427f69593789875ce210f52e22ccf205024) | [52651537048 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651537048) | [Read-only job 162964784335](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52659742487/job/162964784335) |
| 1.21.4-1.21.8 | 5 | [#241](https://github.com/skyRolly/third-person-readable-maps/pull/241) | [ea5bcbb815fc](https://github.com/skyRolly/third-person-readable-maps/commit/ea5bcbb815fca7307b18984df7f0fb9caf37962d) | [52651552498 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651552498) | [Read-only job 162974875736](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52662745728/job/162974875736) |
| 1.21.9-1.21.10 | 2 | [#242](https://github.com/skyRolly/third-person-readable-maps/pull/242) | [67a187305a93](https://github.com/skyRolly/third-person-readable-maps/commit/67a187305a931f004dc42e7677b9d7cee781105e) | [52651568046 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651568046) | [Read-only job 162974876311](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52662745728/job/162974876311) |
| 1.21.11 | 1 | [#244](https://github.com/skyRolly/third-person-readable-maps/pull/244) | [f2bcc19970e7](https://github.com/skyRolly/third-person-readable-maps/commit/f2bcc19970e703af8bc82e6bcf1aa857acadab66) | [52651328682 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651328682) | [Submission 141843849](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651526039/job/162950345643) |
| 26.1-26.2 | 4 | [#245](https://github.com/skyRolly/third-person-readable-maps/pull/245) | [31e9be5574a9](https://github.com/skyRolly/third-person-readable-maps/commit/31e9be5574a9caae169b875222448d4ef3c94f4d) | [52651349397 / 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651349397) | [Submission 141843722](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52651514463/job/162950188240) |

## What the records cover

The [transition](transition.json) pins the previous selection and the
new inputs. The original reviewed commits, owner merges and intermediate
legacy commits are retained in [commits](commits). The ten legacy
monitors advance to the corresponding maintenance commits. None retires.

The [read-only inventories](inspections.json) use separate checkouts
and compare resolved inputs with the products and their push graphs.
The [two producer receipts](trusted-receipts.json) include independent
bounded builds. GitHub accepted the snapshots for non-default branches
and explicitly excluded them from repository dependency results.

The new [resolution records](audits.json) preserve earlier findings and
do not assign new advisory results or accept risk. Independent dependency
and Gradle tool review remain required. [API checks](static.json),
[adjacent controls](negative.json) and [entrypoint tests](entrypoints.json)
cannot replace installed-client checks or a non-publishing rehearsal.

Check consistency with the first command and readiness with the second.
Only the second command requires every outstanding item to be complete.

    python3 scripts/validate_current_evidence.py
    python3 scripts/validate_current_evidence.py --require-complete
