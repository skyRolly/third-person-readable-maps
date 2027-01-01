# Maintenance audit of January 1, 2027 UTC

[Run 53073410098, attempt 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/attempts/1)
ran on main at `14e2f2fa082586ef0d2c4ff86af1f581beef251a`. A manual dispatch
used the maintenance workflow and its full matrix. This was not a cron event.
All 13 read-only graphs and Gradle 9.9.4 checks succeeded. Every job failed
at `Query OSV for snapshot packages` and retained a complete failing report.

| Job by group | Versions | Matches | Blocking | Warnings |
| --- | ---: | ---: | ---: | ---: |
| [1.14-1.14.4](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957722) | 5 | 27 | 15 | 12 |
| [1.15-1.16.5](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957469) | 9 | 27 | 15 | 12 |
| [1.17-1.19.2](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957599) | 8 | 53 | 30 | 23 |
| [1.19.3](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957769) | 1 | 24 | 14 | 10 |
| [1.19.4-1.20.4](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957681) | 6 | 42 | 26 | 16 |
| [1.20.5-1.20.6](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957595) | 2 | 28 | 20 | 8 |
| [1.21-1.21.1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957491) | 2 | 28 | 20 | 8 |
| [1.21.11](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957286) | 1 | 41 | 26 | 15 |
| [1.21.2-1.21.3](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957629) | 2 | 45 | 36 | 9 |
| [1.21.4-1.21.8](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957561) | 5 | 52 | 45 | 7 |
| [1.21.9-1.21.10](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957431) | 2 | 59 | 53 | 6 |
| [26.1-26.2](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957518) | 4 | 53 | 34 | 19 |
| [26.3](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53073410098/job/164345957586) | 1 | 11 | 11 | 0 |
| Total | 48 | 490 | 345 | 145 |

The 345 blocking occurrences include 22 Critical, 177 High, 131 Moderate and
15 Low. A match can cover several versions within a group. The
[previous review](../dependency-review-2026-12-31/README.md) and the
original failing attempts are unchanged. The audit found no new, changed
or missing identities. The Gradle tool reports match the existing pins.

## How to check the handoff

The [index](index.json) records the coordinator, workflow, product commits,
trees, job links, inventories and hashes. [Original uploads](original-uploads.zip)
contains both service archives per group under their numeric artifact IDs.
The [selection](../../current-evidence.json) pins the original dependency
report bytes. The historical snapshot references keep their original digests.
Compare each new graph by commit, ref and canonical package inventory.

From the repository root, run the following offline checks.

```sh
python3 -B -m unittest discover -s tests -p test_maintenance_audit_archive.py
python3 -B scripts/validate_current_evidence.py
python3 -B scripts/audit_candidate_dependencies.py matrix
```

The archive test checks this dated run independently of future decisions.
The selector retains one pending dependency requirement per group at the
handoff. The candidate matrix is empty because all ten prior transition
sources now have authoritative reports. Maintenance monitoring continues
for all 13 groups. No runtime result, risk acceptance or release approval
follows from the transfer.
