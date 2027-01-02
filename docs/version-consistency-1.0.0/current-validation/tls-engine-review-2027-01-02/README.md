# Native engine prerequisite for the selected Netty handlers

[GHSA-4g8c-wm8x-jfhw](https://github.com/netty/netty/security/advisories/GHSA-4g8c-wm8x-jfhw)
(CVE-2025-24970) requires a native SSLEngine for the described impact.
The affected SslHandler classes are present. The reviewed stock inputs
do not provide the required native engine. This conclusion is limited
to five exact matches, including every build and runtime scope below.

| Netty handler | Product group | Runtime versions | Build |
| --- | --- | --- | --- |
| 4.1.97.Final | 1.19.4-1.20.4 | 1.20.2, 1.20.3, 1.20.4 | No match |
| 4.1.97.Final | 1.20.5-1.20.6 | 1.20.5, 1.20.6 | Yes |
| 4.1.97.Final | 1.21-1.21.1 | 1.21, 1.21.1 | Yes |
| 4.1.97.Final | 1.21.2-1.21.3 | 1.21.2, 1.21.3 | Yes |
| 4.1.115.Final | 1.21.4-1.21.8 | 1.21.4 | Yes |

## How the prerequisite was checked

The [inventory](classes.json) binds the publisher manifests, client,
mapped game, mod, loader, library and JVM inputs to the earlier
decisions. It also retains Maven source and class hashes, upstream tag
commits and separate positive controls. The two Netty archives supply
a JDK delegate and OpenSSL adapters. The latter require the external
io.netty.internal.tcnative.SSL bridge. The Conscrypt adapter requires
org.conscrypt.Conscrypt. Neither dependency is available in these
inputs. A platform TLS library by itself cannot provide a Java engine.

- The static inventory covers 250 distinct archives including all 218
  launcher library variants for these versions. It checks class parents,
  service registrations, known bridges and nested archives. The only
  direct engine subclasses in these archives are the two Netty bases
  described above. Across 11 pinned publisher module images, the only
  direct SSLEngine and SSLContextSpi subclasses are SunJSSE classes.
  The image comparison did not launch the game.
- [Linux and Windows launcher results](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53228347835)
  record SunJSSE for TLS on each selected publisher JVM. Both [original
  uploads](origins.zip) precede this ledger change. A provider listing
  alone would not exclude an optional direct Netty engine.
- [Linux and Windows build results](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53229904913)
  use the later class reader. The [eight uploads](builds.zip) cover
  Java 25, Gradle 9.9.4 and the four matching build selections. Searches
  for SSLEngine and SSLContextSpi include versioned and nested classes.
  Besides the selected Netty handler only HttpCore 4.4.16 refers to a
  checked type. Its KeyManagerDelegate extends X509ExtendedKeyManager.
  Each JDK module inventory again identifies the SunJSSE roots.
- Separate inspection of both matching tcnative Java artifacts finds
  the missing bridge. The Conscrypt control also produces independent
  engine and context roots. No optional provider was installed.

This assessment excludes modified installations. Reopen for changed
sources, inventories, advisories, JVMs, providers, plugins, mods, native
libraries, transformations or class paths. Continue tracking an aligned
publisher upgrade to at least 4.1.118.Final for this advisory. The
review supplies no runtime security observation, installed-game test,
acceptance of risk or release permission.

## Source and audit on January 2, 2027 UTC

The [main audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53228989872)
and [proposal audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53231298497/attempts/1)
both failed on advisory findings. Both used the same 13 product sources
and scanner. The intervening collector change only adds a diagnostic.
All 13 Gradle tool reports are clean. Exactly five of 786 matches
changed. The other eight groups have byte-identical reports between
the two audits.

The [index](index.json) binds both ledgers, [previous selection](previous-selection.json),
new selection, [retained inputs](inputs.zip) and [ten original uploads](uploads.zip).
Four selected reports move from January 1 to January 2. The 1.19.4-1.20.4
report was already from January 2. Original reports and earlier upstream
review references remain available.

574 matches block release, comprising 29 Critical, 283 High, 242 Moderate
and 20 Low occurrences. The other 212 comprise 172 upstream warnings and
40 scoped non-applicability decisions. No finding disappeared.
