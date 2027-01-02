# Candidate assembly after the publication confirmation change

At 2027-01-02T04:31:44.001986Z the offline runner assembled all 13 product
JARs for 48 Minecraft versions on coordinator
`2ae5edeae50a4da12cf4f50b90f902fc81233aac`. The runner checked the exact
Git tree and source bytes. Only `scripts/release_github.py` changed in the
coordinator file inventory since the
[preceding assembly](../rehearsal-2027-01-01-audit-schedule/record.json).

The original job IDs, product commits and JAR bytes are unchanged. The
first CI run correctly refused to bind the previous assembly to the new
script. This record covers candidate assembly only. It does not record a
new build, an installed game, a security observation or a release.
