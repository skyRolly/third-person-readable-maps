# Netty LZ4 provider review

This review is specific to GHSA-mj4r-2hfc-f8p6 (CVE-2026-42583). It
distinguishes the Netty Lz4FrameDecoder class from the external
implementation required to construct it. It makes no claim about any
advisory on lz4-java itself.

## Checked inputs

| Component version | Games without the external classes | Build selections | Matches |
| --- | --- | --- | ---: |
| 4.1.25.Final in netty-all | 1.14 through 1.17.1 | 1.14-1.14.4, 1.15-1.16.5, 1.17-1.19.2 | 3 |
| 4.1.68.Final in netty-all | 1.18, 1.18.1, 1.18.2 | None | 1 |
| 4.1.77.Final | 1.19, 1.19.1, 1.19.2 | None | 1 |
| 4.1.82.Final | 1.19.3, 1.19.4, 1.20, 1.20.1 | 1.19.3, 1.19.4-1.20.4 | 2 |
| 4.1.97.Final | 1.20.2, 1.20.3, 1.20.4 | None | 1 |

All five unmodified Maven artifacts agree with the corresponding launcher
classes. In each version all four public constructor signatures lead to a
call on an external LZ4Factory to obtain an LZ4FastDecompressor. The
published source files match the Maven source artifacts and the class
references in the shipped JARs. The [review index](classes.json) records
the tag commits, entry hashes, public signatures and factory calls.

The 29 game versions in the table and the five build inventories supply
neither required class. The other 19 games supply both. In particular
1.20.2 and 1.20.5 both have the 4.1.97.Final decoder. Only the latter
includes the external implementation. The other eight matching records
remain blocking. Versions outside the affected range do not establish
an outcome for older versions.

## Independent checks

- [Original launcher jobs](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53225870542)
  used the selected publisher JVMs on Linux and Windows. The retained
  [uploads](origins.zip) include archive membership, system resource
  presence, exact product identities and per-game selection hashes. The
  additional static comparison covers all 699 library variants, 48 client
  inputs, 43 mapped game inputs, 13 product JARs and 7 loader inputs,
  including their nested archives. No decoder was invoked.
- [Build jobs](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53225870521)
  cover the five affected groups and four positive controls on both hosts.
  The [uploads](builds.zip) retain all 18 inventories. Each job used an
  isolated build home, the pinned Wrapper, Gradle 9.9.4 and Java 25.
  The 42 Kotlin compiler entries use a relocated package. No entry there
  provides an original name. The positive controls retain the actual
  org.lz4 library as a separate provider on the build class paths.

The conclusion applies only to these reviewed stock inputs. Reopen it
when a library, class path, provider, mod, JVM, transformation, source,
inventory or advisory changes. Additional software and custom loaders are
outside this decision. Neither archive membership nor these resource
checks establish installed-game behavior or security acceptance.

## Source and audit on January 2, 2027 UTC

The [main audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53225735761)
and [proposal audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53227392836/attempts/1)
both failed on advisory findings. Both used the same 13 product sources
and scanner. All 13 Gradle tool reports are clean. Exactly eight of 786
matches changed in the five groups above. For the other eight groups
the new reports are byte identical to their main counterparts.

The [index](index.json) binds the earlier and new ledgers, [selection
before the change](previous-selection.json), current selection, [retained
inputs](inputs.zip) and [ten original uploads](uploads.zip) from the five
affected jobs. The two groups starting at 1.19.3 and 1.19.4 moved from
January 1 to January 2. The 1.19.3 report now explicitly records an
empty supplemental mapping set. No coordinate was added. The first
three groups already had January 2 reports. Earlier reports remain intact.

579 matches block release, comprising 29 Critical, 288 High, 242 Moderate
and 20 Low occurrences. The other 207 comprise 172 upstream warnings and
35 scoped non-applicability decisions. No finding disappeared.
