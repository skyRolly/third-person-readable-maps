# Gradle upstream advisory comparison

Status: additional technical comparison, pending independent security review.
This record does not accept any risk, authorize integration, or authorize a
release. The proposed audit guard remains closed.

On 2026-12-18 UTC, the public Gradle advisory API returned 31 records. Their
IDs, descriptions, severities, states, summaries, update timestamps and
vulnerable ranges match the proposed 2026-12-16 metadata record, whose SHA-256 is
`de540e970901bebafd8f9feabc00309454f079ec09c4be7ab23bd714e6b32999`.
The companion JSON records the live response and old feed digests, per-record
comparison, and exact ranges. The full live response is retained separately as
local source evidence; it is not a runtime observation.

The seven previously pinned records remain published with unchanged affected
ranges. Four descriptions were byte-identical. The changes in
`GHSA-35pj-rg5r-8rpv`, `GHSA-gqrr-4j89-5267`, and
`GHSA-pcp8-98xm-c6pr` consisted only of the displayed text of cross-reference
links; their linked advisory IDs remained unchanged. Their current descriptions
and hashes were independently compared with the preserved prior feed.

Three additional upstream records require inclusion in the independent review:

| Advisory | Severity | Affected Gradle version | Fixed version |
| --- | --- | --- | --- |
| GHSA-57jm-8cq8-3rhh | medium | `< 6.7` | 6.7 |
| GHSA-586q-8676-p43g | critical | `>= 9.0.0, <= 9.9.3` | 9.9.4 |
| GHSA-882j-w269-vr32 | high | `>= 9.0.0, <= 9.9.3` | 9.9.4 |

The last two records also contain separate 8.x ranges, preserved in the JSON.
The proposed auditor's range function returned no direct match for 9.9.4 against
this live feed. That diagnostic is not a successful guarded audit; it says
nothing about game or other dependency findings. The outstanding source-bound
maintenance scans and candidate monitoring findings remain unresolved. Keep
`UPSTREAM_REFRESH_REVIEWED = False` until independent security review and a
separately reviewed policy change are complete.
