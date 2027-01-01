# Candidate assembly after correcting the replay archive name

[Dependabot job 164547232387](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53137388935/job/164547232387)
interpreted the first line of the archived launcher JSON as a Python
requirement. The [archived JSON](../../replay-sources-2026-12-19/launcher-runtime.json)
now keeps its native extension. Its SHA-256 remains
`894b2176d050f35ecb9bb205e3b7a2b97cdd229c289198709d81ed5012a12c11`.
No package or scan is excluded.

The [previous assembly](../rehearsal-2027-01-01/record.json) retains the
original coordinator. The [new record](record.json) binds the updated
validator in `0d88be1b0b3301df69b7641b87a21b638dd32bb5`. The [payload](payload.zip)
retains the original Linux and Windows inputs, all 13 product JARs and
the 48 declared game versions. There were no new product builds.
This offline assembly grants no runtime, security or release approval.
