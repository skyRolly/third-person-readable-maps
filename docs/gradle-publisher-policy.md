# Owner decision on Gradle publisher metadata

## Scope of the decision

This is the separate source proposal for the [December 16 metadata review](dependency-evidence/gradle-upstream-review-2026-12-16.md).
The owner should independently compare the descriptions, dates, affected
packages and ranges in the links below with the [retained metadata](dependency-evidence/gradle-upstream-feed-2026-12-16-metadata.json).
If any comparison is unresolved, leave the proposal open. Integrating this
dedicated change adopts precisely these pins for the Gradle tool audit on
all 13 maintenance sources. Keep the December record's original pending
status and bytes intact.

No decision here accepts an advisory, clears a dependency finding, retires
a monitor or authorizes production. No runtime evidence is supplied.
A green CI run checks the implementation. The owner makes the review decision.

## Publisher comparison

The retained December 31 comparisons ran between 01:38:58 and 01:39:05 UTC.
The descriptions of four of the seven earlier records stayed byte-identical.
Three changed only in reference labels, with the same link destinations in
the same order. Three records were added. The [9.9.4 release notes](https://docs.gradle.org/9.9.4/release-notes.html)
cite nine entries. Use the publisher entry for the older 6.7 correction.
The short digests locate the full description hashes in the retained metadata.

| Publisher entry | Description since November | Fix on the relevant line | SHA-256 prefix |
| --- | --- | --- | --- |
| [GHSA-57jm-8cq8-3rhh](https://github.com/gradle/gradle/security/advisories/GHSA-57jm-8cq8-3rhh) | Added in December | 6.7 | `6e91a17d799e` |
| [GHSA-586q-8676-p43g](https://github.com/gradle/gradle/security/advisories/GHSA-586q-8676-p43g) | Added in December | 9.9.4 | `e7be5fb207ed` |
| [GHSA-882j-w269-vr32](https://github.com/gradle/gradle/security/advisories/GHSA-882j-w269-vr32) | Added in December | 9.9.4 | `3a8fd54a4cb2` |
| [GHSA-35pj-rg5r-8rpv](https://github.com/gradle/gradle/security/advisories/GHSA-35pj-rg5r-8rpv) | Reference labels only | 9.9.2 | `96f48371e3bb` |
| [GHSA-gqrr-4j89-5267](https://github.com/gradle/gradle/security/advisories/GHSA-gqrr-4j89-5267) | Reference labels only | 9.9.1 | `64d9fd181c8a` |
| [GHSA-pcp8-98xm-c6pr](https://github.com/gradle/gradle/security/advisories/GHSA-pcp8-98xm-c6pr) | Reference labels only | 9.9.1 | `fa555f3fb527` |
| [GHSA-3cfg-jpcr-gfp3](https://github.com/gradle/gradle/security/advisories/GHSA-3cfg-jpcr-gfp3) | Unchanged | 9.9.1 | `aeebcbe8674d` |
| [GHSA-4mf6-7pm2-6wm8](https://github.com/gradle/gradle/security/advisories/GHSA-4mf6-7pm2-6wm8) | Unchanged | 9.9.2 | `e1477c73a5a7` |
| [GHSA-7f7r-77ff-fr6f](https://github.com/gradle/gradle/security/advisories/GHSA-7f7r-77ff-fr6f) | Unchanged | 9.9.2 | `a9324414711b` |
| [GHSA-99wf-vhq9-wm2x](https://github.com/gradle/gradle/security/advisories/GHSA-99wf-vhq9-wm2x) | Unchanged | 9.9.2 | `00cb25008d9f` |

## Exact policy and follow-ups

- The retained metadata file has SHA-256
  `de540e970901bebafd8f9feabc00309454f079ec09c4be7ab23bd714e6b32999`.
- The policy has SHA-256
  `2d51f309f649ebb4150917d81b9374530812728a51d19ff256f5c79202a1d49c`.
  It hashes canonical ASCII JSON with sorted keys and compact separators.
  The object contains `feed_sha256` and `pins`. Each advisory ID maps to
  its update timestamp and full metadata digest, in that order.

The [producer](../scripts/audit_gradle_tool.py) checks this policy and
its own deployed bytes before an upstream request. On the official main
event it verifies the exact Actions SHA in the coordinator checkout,
including shallow checkouts.

For a dispatch from a reviewed branch or tag, both monitoring jobs and
the release dry-run fetch branch and tag history in the coordination
checkout. This keeps the chosen coordinator revision and supplies the
`refs/remotes/origin/main` snapshot needed to compare the producer.
The product checkout remains separate. Missing main or different producer
bytes still block the check. Scheduled main runs keep their shallow
coordination checkout. Production dispatches still require main.

When a PR supplies a Gradle follow-up, the coordination job checks
the auditor against the same main reference as the security continuity
jobs. A shallow PR checkout alone lacks that reference. The input review
keeps the PR merge checkout and still rejects a missing or different
deployed auditor. The main push uses its exact event commit.

Offline inspection reads the local remote-tracking snapshot without
fetching. A stale local ref cannot attest to current remote state.
The source check can establish deployment, but cannot attest to a
person's review.

The tool still evaluates the publisher feed and refuses missing, changed or
withdrawn pinned entries. An affected version still fails. A subsequent
report must identify the same product commit, wrapper and executing
auditor as the reviewed selection. Retain the original run, attempt and
artifact bytes for [each follow-up](dependency-monitoring.md#follow-up-results-for-the-current-release-selection).
