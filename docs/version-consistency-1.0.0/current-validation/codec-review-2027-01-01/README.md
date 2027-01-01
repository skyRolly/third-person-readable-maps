# HAProxy outbound encoder applicability

On 2027-01-01 UTC, the review checked one necessary component of
[GHSA-wh89-7897-x99h](https://github.com/advisories/GHSA-wh89-7897-x99h).
The published range includes the older component. The reported issue
requires the V1 outbound encoder and a message supplied for encoding.
Decoding an incoming message is a different operation.

## Source and binary boundary

Netty's [4.1.25.Final source](https://github.com/netty/netty/tree/c67a3b0507d847a9f01c886b944ced015245ecc9/codec-haproxy)
predates the [addition of the encoder](https://github.com/netty/netty/commit/37948bc9debb3646150365e21da5d38342bbb3c5)
on 2020-04-16 UTC. The older tag is an ancestor of that commit, which
is an ancestor of 4.1.68.Final. The two comparison URLs, commit IDs, JAR
digests, class digests and public constructor signatures are in
[classes.json](classes.json).

Use the [component comparison procedure](../netty-coverage-2027-01-01/README.md)
on the two netty-codec-haproxy packages and the two netty-all archives.
Compare the complete io/netty/handler/codec/haproxy/ class entries,
including any multi-release variants. Inspect the public declarations of
io.netty.handler.codec.haproxy.HAProxyMessage with javap -public using
each archive separately. No application or protocol execution is needed.

| Netty | Classes | Public message constructors | Decoder | Encoder | Game versions |
| --- | ---: | ---: | --- | --- | ---: |
| 4.1.25.Final | 13 | 0 | present | absent | 16 |
| 4.1.68.Final | 19 | 2 | present | present | 3 |

All component classes match the respective aggregate. The pinned client
and companion libraries supplied no additional copy in either selection.
The [Linux and Windows observations](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53185738220)
came from PR #285 at d8e5b74da9c26762d01a11a5baf3159b0f438c2a,
attempt 1. The original uploads in origins.zip contain the full per-archive
class lists. They cover all 48 selected clients and both platform selections.
The 29 other games have neither aggregate. None of this evidence establishes
what a modified installation loads.

## Decision boundary

Only the 4.1.25.Final mapping for this advisory is inapplicable in the three
pinned groups. Keep all three matches visible under their original keys,
including the corresponding Gradle scopes. Keep the 4.1.68.Final match
blocking, even in the group that also has 4.1.25.Final. Keep every decoder
finding. Reopen review if any source, inventory, scope, class provider or
advisory changes. The component and game version numbers are not interchangeable.

The previous scans remain failures. The follow-up must still fail each of
the 13 groups on other findings. This review does not accept risk, approve
a replacement JAR, establish runtime security or authorize release.

## Audit replay

The [predecessor](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53186512602)
produced twelve complete reports in attempt 1. Maven Central returned
HTTP 429 during graph generation for 1.20.5-1.20.6. Its
[retry](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53186512602/job/164702662485)
completed the query and failed on the same 20 blocking matches as before.
Keep that attempt separate.

The [follow-up](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53186891156)
used the proposed ledger at e9949381f41121bdfe6e9f7c5eace4a637bdf585 in
one attempt. The 13 jobs completed their inventories and failed on OSV
matches. All 13 Gradle tool checks had zero findings. The other ten
dependency reports were byte-identical. The active selection changes
only the three reports with new decisions. The aggregate review and its
614 blockers remain immutable. The successor has 611 blockers across
786 group, package and advisory keys.

[index.json](index.json) identifies the original uploads, scanner versions
and exact product sources. uploads.zip retains the three changed reports,
tool results and graphs. inputs.zip retains the proposed selection, ledger,
scanner and collector inputs for offline regression tests.
