# Content formats in the original Netty handlers

The [published advisory](https://github.com/advisories/GHSA-f6hv-jmp6-3vwv)
lists both HTTP components in 4.1.25.Final. Its specific behavior requires
selecting one of the Brotli, Zstandard or Snappy decoders. The stock
HTTP and HTTP/2 selectors in this release cannot select any of the three.
This review preserves the published range and all matches.

## Check the distribution

The [source and class index](classes.json) records the release commits,
Maven Central source archive and member digests, and line numbers. Compare
each tagged source file to its released source archive entry. The default
branches of both selectors return null for unsupported encodings.
Use javap -c -p on each original component and the game distribution
independently. Check the complete selector including its return paths,
the referenced HttpHeaderValues fields and decoder creation calls.
Do not rely on the absence of a constructor option or a missing caller.

| Release | Component class count | HTTP dispatch | HTTP/2 dispatch |
| --- | ---: | --- | --- |
| [4.1.25.Final](https://github.com/netty/netty/tree/c67a3b0507d847a9f01c886b944ced015245ecc9) | 338 + 250 | gzip and deflate with aliases | Same |
| [4.1.68.Final](https://github.com/netty/netty/tree/7d34282f9d2ffdd64c91cb4780b09902d9779b92) | 379 + 273 | Also br | Also br |

Use the [component procedure](../netty-coverage-2027-01-01/README.md)
to compare all class bytes against both netty-all archives. The embedded
distribution and the component have identical selectors. The later release
is a positive control for format support. No decoder was invoked.

## Rule out another provider in this selection

The [Linux and Windows inventories](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53188708465)
cover 48 releases. The original uploads are in [origins.zip](origins.zip).
They identify the client, marked libraries and companion hashes. A separate
offline inspection checked the two handler paths in all 114 distinct
archives selected by the 19 games with an aggregate. Use the published
hashes to identify each archive before listing entries. Include alternate
and multi-release entries. The inspected table maps SHA-256 to all matching
paths and class digests. Only the two aggregates contain these handlers.
Each platform accounts for 658 archive selections across those games.

For the 16 older games, retain both matches in each of three groups as
source-bound non-applicability decisions, including Gradle scopes. Keep
the five later matches blocking. The other 29 games do not select either
aggregate. Keep all other advisories, including other compression findings,
under their own reviews. An extension, custom decoder, modified game or
different provider is outside this evidence. Recheck any change in sources,
advisory, scopes or inventory. This comparison neither establishes safety
of general decompression nor grants risk acceptance or release authority.

## Exact review and replay

The [prior main audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53189994548)
and [proposed ledger audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53190728008)
both completed all 13 dependency and tool inventories. Both failed on
known matches. The only dependency report changes are the six decisions.
No match disappeared. The 13 Gradle 9.9.4 reviews had no findings.

The three affected jobs have both original uploads in uploads.zip. The
[index](index.json) binds them to one workflow attempt, the ledger, the
product sources, the retained inputs and both selections. Ten other
reports matched the prior run byte for byte. The selected reports for
those groups remain unchanged, including four older reports without the
empty supplemental mapping field. The previous ledger is preserved in
the [encoder inputs](../codec-review-2027-01-01/inputs.zip).

All 786 keys stay visible. The 605 failures include 29 Critical, 308 High,
248 Moderate and 20 Low. The 181 other matches comprise 172 upstream
warnings and nine exact non-applicability decisions. No Critical or High
match was converted to an upstream warning.
