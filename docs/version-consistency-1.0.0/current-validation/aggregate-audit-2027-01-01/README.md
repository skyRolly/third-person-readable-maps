# Embedded dependency audit on 2027-01-01 UTC

The [first scan](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53180517262/attempts/1)
at f7c42fb7cc28f2f58a58dda6ebbbc280af3885ae covered 13 product commits and
48 games. All 13 jobs completed both scans and failed the dependency check.
The [index](index.json) binds each job to the two original uploads, source,
inventory and reports in [original-uploads.zip](original-uploads.zip).

The previous 490 occurrences and 172 warning decisions remain unchanged.
The two legacy netty-all archives account for another 296 blocking keys.
These represent 144 package-version and advisory pairs and 74 advisory IDs.
The selected reports now contain 786 matches including 614 blockers
(29 Critical, 314 High, 251 Moderate and 20 Low). A key combines product
group, package URL and advisory. Multiple groups can share an advisory.

| Product group | Games using the aggregate | Added | Total blockers |
| --- | ---: | ---: | ---: |
| 1.14-1.14.4 | 5 | 76 | 91 |
| 1.15-1.16.5 | 9 | 76 | 91 |
| 1.17-1.19.2 | 5 | 144 | 174 |

For each addition the review checked the explicit affected Maven version
in the original advisory, the advisory fingerprint, the full scope list,
the game distribution owner and the [matching component bytes](../netty-coverage-2027-01-01/README.md).
The ledger records the source, inventory and original report digest. It
retains Further investigation for every addition. The fixed version in
each follow-up describes the module in that advisory. It cannot establish
compatibility or replacement of the complete launcher distribution.
The review establishes neither runtime use nor non-applicability.

## Follow-up and retry boundaries

The [follow-up](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53182444631/attempts/1)
used 367074a39e6a126f355b55fe1ba19f2f015593ec. Attempt 1 produced complete
reports for 12 groups. The three groups above select original producer
reports from this attempt. Each added key changed from new to known.
No blocking flag, severity, advisory, scope or inventory changed.
The other nine completed reports matched the first scan byte for byte.

The [26.3 job](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53182444631/job/164689047965)
timed out on the Gradle 9.9.4 download and the upstream feed. Its OSV
step was skipped. The [single retry](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53182444631/job/164691583761)
produced graph 18419342162 and report archive 18418729450. Its reports
matched the first scan. The job failed on four dependency matches.
The retry is separate and supplies no part of the selected reports.

[review.json](review.json) indexes the three report and graph pairs in
[review-uploads.zip](review-uploads.zip). Its completion totals refer to
attempt 1 alone. [review-inputs.zip](review-inputs.zip) retains the two
selections, reviewed ledger and scanner sources. The original ledger and
configuration are in the [publisher inputs](../publisher-adoption-2027-01-01/sources.zip).
The automatic input review checks the original 13 groups, the three
additional report pairs and the ten unchanged selections. The original
Gradle tool pins and all product and release identities stay in place.

Run the following from the repository root.

    python3 -B -m unittest discover -s tests -p test_aggregate_review.py
    python3 -B -m unittest discover -s tests -p test_launcher_origins.py
    python3 -B scripts/validate_current_evidence.py --require-complete

The last command must continue to report pending dependency advisories
while these findings stand. Neither audit grants production clearance.
