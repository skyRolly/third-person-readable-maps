# Matched publisher components, January 1, 2027 UTC

This follow-up records which distributor supplies an update. All 48 supported
games keep their original versions and inventories. No replacement library
is added to the mod. A warning still records an affected version. Nothing
here establishes non-applicability, a mitigated runtime, accepted risk or
release authority.

## Reference distributions

Minecraft 26.4 and 26.4.1 are comparison releases only. Neither is a product
in the release plan. The archived publisher index binds their original
manifests. The full 57-package inventories agree. A separate OSV query
covered that union. The retained result still lists GHSA-qv9r-c865-cp47
on Log4j API 2.26.0. The Netty or LZ4 comparison gives no credit to Log4j.

The [comparison archive](comparison.zip) retains the original manifests,
the query results, both server archive identities, and archive and member
digests. On both releases the 18 inspected launcher archives were identical
to the corresponding server libraries. No server was started. The entire
15-entry Netty selection remains on 4.2 with unchanged OS and architecture
rules. Both reviewed Netty archives match the Maven Central files exactly.
No 4.1 selection can use a 4.2 example.

The vendor distribution uses the literal LZ4 version 1.12.1-mojang.
A missing OSV match on a suffixed version alone is insufficient. We also
queried 1.12.1 and compared every entry of the original archives. All 85
Java classes and eight of nine native files are identical. Only the
Windows x64 DLL differs. Every byte before its certificate table matches
except the PE checksum, the certificate directory entry and six zero
alignment bytes. The certificate table ends at EOF. This comparison
does not validate certificate trust. To inspect the pinned files offline,
use the [Maven file](https://repo.maven.apache.org/maven2/at/yawk/lz4/lz4-java/1.12.1/lz4-java-1.12.1.jar)
and the [publisher file](https://libraries.minecraft.net/at/yawk/lz4/lz4-java/1.12.1-mojang/lz4-java-1.12.1-mojang.jar).

    python3 -I -B compare_payloads.py lz4-java-1.12.1.jar lz4-java-1.12.1-mojang.jar

The older org.lz4 coordinate is outside this comparison. The newer
at.yawk.lz4 archive is not a drop-in change to that product. No Android
or cross-major boundary is used for Guava.

## Review scope

| Affected library | Selected versions | Advisory | Same-line boundary | Occurrences |
| --- | --- | --- | --- | ---: |
| netty-codec-http | 4.2.7, 4.2.15, 4.2.16 Final | GHSA-8c42-7qj2-3j46 | 4.2.17.Final | 4 |
| netty-handler | 4.2.7, 4.2.15, 4.2.16 Final | GHSA-fccg-mwvh-qqg4 | 4.2.17.Final | 4 |
| at.yawk.lz4:lz4-java | 1.8.1, 1.10.1 | GHSA-xx22-p4ch-683r | 1.11.1 | 3 |
| at.yawk.lz4:lz4-java | 1.8.1, 1.10.1 | GHSA-4v53-57pg-c464, GHSA-6cx8-rjf8-pr8g | 1.11.2 | 6 |
| at.yawk.lz4:lz4-java | 1.8.1, 1.10.1 | GHSA-343h-94h5-c4wr, GHSA-gm45-99xc-r7wv | 1.11.4 | 6 |

These Low and Moderate records affect 1.21.11, 26.1, 26.1.1, 26.1.2,
26.2 and 26.3. The other ten product groups have no matching selected
coordinate on these lines. The example packages are Netty 4.2.19.Final
and at.yawk.lz4 1.12.1-mojang. Even where an upstream update exists,
all Critical and High findings remain failures. Nothing in the new
inventory replaces a selected game, an earlier audit or a runtime observation.

## Audit replay and limits

[Run 53079572337](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53079572337)
used commit `af4a2a5a43574c38bd6047fb58fab43334fcb8f6`, attempt 1.
All 13 groups failed the dependency audit. The Gradle tool checks passed.
The [run index](run.json) identifies the 26 [original uploads](original-uploads.zip).
The [source archive](sources.zip) binds both decisions and both selections.
Only the three changed dependency reports replace their predecessors in
the active selection. All earlier reports remain available.

| Product group | Previous blocking | Current blocking | Newly visible warnings |
| --- | ---: | ---: | ---: |
| 1.21.11 | 24 | 17 | 7 |
| 26.1-26.2 | 32 | 23 | 9 |
| 26.3 | 11 | 4 | 7 |
| Ten other groups | 274 | 274 | 0 |
| Total | 341 | 318 | 23 |

The 490 occurrences now include 172 warnings and 318 failures. No package,
finding, original severity, source reference or review deadline was removed.
The automatic comparison checks both ledgers against the same audit inputs.
It also checks both transitions if the preceding native transport review is
still pending. This is an input comparison only. It gives no runtime credit
and cannot authorize a tag or release.
