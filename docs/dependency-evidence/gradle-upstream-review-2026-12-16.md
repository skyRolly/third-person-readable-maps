# Gradle upstream metadata review candidate

Status: pending independent security review. This record does not accept risk,
approve integration, or authorize release. The proposed auditor explicitly
returns an incomplete result while this review is pending; the live gate must
remain in place. Completing the review requires a separately reviewed source
change, not a local test override.

The 2026-11-21 retained upstream feed remains unchanged, with SHA-256
`2861b10b7bdf221e2ac438963bc5ec417d843535937a9f28a87af0412dca605c`.
The filtered 2026-12-16 metadata record has SHA-256
`de540e970901bebafd8f9feabc00309454f079ec09c4be7ab23bd714e6b32999`.
It contains public status, package ranges and description digests, but not full
advisory descriptions. Reviewers must inspect the exact upstream descriptions
and compare their digests before accepting this refresh.

The seven previously pinned records are still published. Their affected
package and version-range fields are unchanged in the captured metadata. The
descriptions for GHSA-35pj-rg5r-8rpv, GHSA-gqrr-4j89-5267 and
GHSA-pcp8-98xm-c6pr changed and need independent review; the other four
descriptions retained their prior bytes. All seven changed their upstream
update timestamps and summaries.

Three additional public records appeared after the earlier feed:

| Advisory | Severity | Relevant Gradle range | First fixed version |
| --- | --- | --- | --- |
| GHSA-57jm-8cq8-3rhh | medium | `< 6.7` | `6.7` |
| GHSA-586q-8676-p43g | critical | `>= 9.0.0, <= 9.9.3` | `9.9.4` |
| GHSA-882j-w269-vr32 | high | `>= 9.0.0, <= 9.9.3` | `9.9.4` |

The two newer records also list separate 8.x ranges; the complete captured
package ranges remain in the metadata record. The proposed gate pins all ten
records and continues to reject missing, withdrawn or changed pinned records.
It scans every returned upstream advisory and fails when the selected Gradle
version is affected, including advisories not in the pinned set. Tests include
changed, missing and newly affected controls.

The observed product wrapper version is 9.9.4. A nonmatching Gradle tool result
does not dispose of game or Gradle dependency advisories, prove an installed
runtime, or establish safe operational monitoring. The remaining issue #45 and
issue #46 requirements continue to apply.
