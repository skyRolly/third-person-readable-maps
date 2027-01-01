# Desktop Guava distribution review, January 1, 2027 UTC

## Decision

Fifteen of the 490 matches have a desktop distribution comparison.
They remain visible as nine Moderate and six Low upstream warnings.
None of the selected libraries changed. The affected game versions remain
affected. All 16 High Guava occurrences remain blocking, including the one
in the example distribution. No package is approved as a replacement.

| Product group | Affected Minecraft versions | Guava in those versions | Occurrences |
| --- | --- | --- | ---: |
| 1.14-1.14.4 | 1.14 through 1.14.4 | 21.0 | 3 |
| 1.15-1.16.5 | 1.15 through 1.16.5 | 21.0 | 3 |
| 1.17-1.19.2 | 1.17 through 1.17.1 and 1.18 through 1.19.2 | 21.0 and 31.0.1-jre | 5 |
| 1.19.3 | 1.19.3 | 31.1-jre | 2 |
| 1.19.4-1.20.4 | 1.19.4 through 1.20.1 | 31.1-jre | 2 |

There are 68 game-to-finding associations in 26 versions. The other 22
versions have no occurrence of these three advisories. Count each scoped
package and advisory once per group.

## Why this comparison is specific to the desktop releases

The OSV records list Android boundaries. Retain those values verbatim.
No suffix ordering or major-version extrapolation establishes JRE status.
The [retained comparison](comparison.zip) contains the publisher's release
metadata, a commit ancestry comparison, separate JRE queries, Central JAR
identities, the original launcher manifests and both class-origin receipts.

- GHSA-mvr2-9pj6-7w5j (CVE-2018-10237) has separate
  [24.1.1](https://github.com/google/guava/releases/tag/v24.1.1) and
  [25.0](https://github.com/google/guava/releases/tag/v25.0) release notes.
  The 24.1.1 backport is on a different branch. The mainline change
  f89ece572 is an ancestor of both 25.0 and 32.1.2.
- GHSA-5mg8-w23w-74h3 (CVE-2020-8908) and GHSA-7g45-4rm6-3mm3
  (CVE-2023-2976) are named in the
  [32.0.0 release](https://github.com/google/guava/releases/tag/v32.0.0).
  The change feb83a1c8f is an ancestor of 32.0.0 and 32.1.2.
  The [Windows follow-up](https://github.com/google/guava/releases/tag/v32.0.1)
  has the same upstream revision 538888769 on two branches. Its mainline
  commit 5a4a0a7d10 precedes 32.1.2. Do not deploy 32.0.0 as a workaround.
- Minecraft 1.21.3 supplies
  [32.1.2-jre](https://github.com/google/guava/releases/tag/v32.1.2).
  Its size, SHA-1 and SHA-256 agree with the Maven Central archive. The
  selected report for that game lists GHSA-xxph-c9ww-hj94 and none of
  the three advisories above. That High finding still fails the audit.

[Run 53083241850](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53083241850)
observed the class origins on Linux and Windows using the prior selection
at e8196b9fad28bdf2946925380d2e70ff1efaed31. These are ordinary isolated
class definitions without initialization. They establish neither game
execution nor production security observations. Do not override the
launcher's classpath. For example, 1.14 through 1.14.4 call the two-argument
Futures.addCallback overload that is missing in 33.7.2-jre.
