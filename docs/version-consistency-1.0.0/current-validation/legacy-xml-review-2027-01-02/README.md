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
