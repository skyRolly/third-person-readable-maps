# Audit coverage of Fabric mappings, January 1, 2027 UTC

[Run 53139946075, attempt 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/attempts/1)
ran on the [producer](https://github.com/skyRolly/third-person-readable-maps/commit/14778a7a3d12e837bd321a9d49245514ceffb85b)
for #277 by manual dispatch. The [index](index.json) binds the original
[26 job uploads](original-uploads.zip) to their source, job, archive and
report digests. Each graph and each Gradle 9.9.4 tool review succeeded.
All 13 jobs failed on the dependency result with exit code 1.

| Product and job | Games | Added mapping versions | Matches | Blocking |
| --- | ---: | ---: | ---: | ---: |
| [1.14-1.14.4](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195380) | 5 | 4 | 27 | 15 |
| [1.15-1.16.5](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195158) | 9 | 8 | 27 | 15 |
| [1.17-1.19.2](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195296) | 8 | 7 | 53 | 30 |
| [1.19.3](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195311) | 1 | 0 | 24 | 14 |
| [1.19.4-1.20.4](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195159) | 6 | 5 | 42 | 26 |
| [1.20.5-1.20.6](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195368) | 2 | 1 | 28 | 20 |
| [1.21-1.21.1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195363) | 2 | 1 | 28 | 20 |
| [1.21.11](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195250) | 1 | 0 | 41 | 17 |
| [1.21.2-1.21.3](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195017) | 2 | 1 | 45 | 36 |
| [1.21.4-1.21.8](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195267) | 5 | 4 | 52 | 45 |
| [1.21.9-1.21.10](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195243) | 2 | 1 | 59 | 53 |
| [26.1-26.2](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195254) | 4 | 0 | 53 | 23 |
| [26.3](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53139946075/job/164555195360) | 1 | 0 | 11 | 4 |
| Total | 48 | 32 | 490 | 318 |

The supplemental coordinates had no reported matches. Nine groups now
select the expanded original reports. The two single-game intermediary
groups already cover their only mapping in Gradle. The two official
groups need no mappings. Those four selections and all tool reports
stay unchanged. Comparing the parsed reports with their predecessors
leaves only the additional mapping field. Historical files stay intact.

The report selection changes no ledger decision or product input. The
318 failures include all 22 Critical and 177 High occurrences. The
172 upstream warnings remain visible. No security acceptance, installation
test, production observation or release approval follows from this audit.

Run the offline archive checks from the repository root with
`python3 -B -m unittest discover -s tests -p test_maintenance_audit_archive.py`.
