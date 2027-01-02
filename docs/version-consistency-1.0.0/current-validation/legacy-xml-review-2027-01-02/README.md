# Legacy XML provider review

This review covers GHSA-4qhr-g3c6-fcfx for the XML codec embedded in
Netty 4.1.25.Final. Three records cover the Gradle inputs for three
products and the stock runtime inventories for 16 game versions.

| Group | Runtime selection | Linux and Windows |
| --- | --- | --- |
| 1.14-1.14.4 | 1.14 through 1.14.4 | Java 8 |
| 1.15-1.16.5 | 1.15 through 1.16.5 | Java 8 |
| 1.17-1.19.2 | 1.17 and 1.17.1 only | Java 16 |

## Applicability

The affected XmlDecoder class is present. Its static initializer requires the
Aalto InputFactoryImpl class. The constant pool also names the Aalto
AsyncXMLInputFactory type. The [published source](https://github.com/netty/netty/blob/c67a3b0507d847a9f01c886b944ced015245ecc9/codec-xml/src/main/java/io/netty/handler/codec/xml/XmlDecoder.java#L38)
matches the Maven sources. The component class set matches the aggregate
byte for byte. The same decoder bytes appear in 4.1.68.Final, which has
a separate [runtime review](../codec-provider-review-2027-01-01/README.md).
The positive control uses the published Aalto 1.0.0 artifact. It supplies
both class names. Neither name is present in the inputs below.

- [Launcher inventory](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53220538899)
  ran on Linux and Windows. The Java resource lookup and archive lists
  are retained in origins.zip. The hosts cover the 16 launcher versions,
  their exact product selection and the then-active reports.
- The supplementary archive inventory covers 105 distinct launcher library
  variants, including platform classifiers. The 104 inspected stock inputs
  include the selected libraries, clients, remapped clients, products, loader,
  Mixin, ASM and nested inputs. These inventories overlap.
- [Build inventory](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53222896274)
  used the same product trees, Gradle 9.9.4 and Java 25.0.5 on both systems.
  builds.zip retains the six original uploads for these three groups.
  The buildscript, compile, runtime and processor paths, resolved cache,
  generated inputs and all 350 distribution JARs are covered. The 52
  Kotlin compiler entries under a relocated Aalto package supply neither
  required class. A path containing an Aalto substring is insufficient.
- [classes.json](classes.json) binds class, archive and input hashes,
  original job identities, the advisory fingerprint and the source pins.
  The hosted reports describe the declared inputs. They do not measure
  installed clients or execute the decoder against any input.

The unfulfilled class dependency prevents this implementation from being
used under the reviewed inputs. Reopen the decision when a provider, mod,
class path, JVM, transformation, launcher, product, advisory or build input
changes. Additional software and other APIs, including XmlFrameDecoder,
are outside this decision. All three XML findings stay visible in the
audit. Other matches, operational observations and release controls remain
in force. This review confers no risk acceptance or publication authority.

## Source and audit on January 2, 2027 UTC

The [earlier main audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53221274335)
and [proposal audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53224145577/attempts/1)
both failed on advisory findings. Both used the same 13 product sources
and scanner. The intervening build inventory changed no audit inputs.
All 13 Gradle tool reports are clean. The dependency audit changed one
match in each group listed above. The other ten fresh reports are byte
identical to their main counterparts.

The [index](index.json) binds the earlier and new ledgers, [selection
before the change](previous-selection.json), current selection, [retained
inputs](inputs.zip) and the [six original uploads](uploads.zip) from
the three affected audit jobs. The first two selected reports were dated
January 1 and now carry the actual January 2 date. The third was already
dated January 2. Previous reports remain intact. Unaffected groups retain
their selected records, including the four older reports without an empty
additional_intermediary object. These groups have no missing mappings.

Of the 786 matches, 587 block release. They comprise 29 Critical, 296 High,
242 Moderate and 20 Low occurrences. The other 199 comprise 172 upstream
warnings and 27 scoped non-applicability decisions. No finding disappeared.
