# Build provider inventory

The inventory identifies the build inputs supplying
the XML, native TLS and LZ4 provider classes relevant to GHSA-4qhr-g3c6-fcfx,
GHSA-4g8c-wm8x-jfhw and GHSA-mj4r-2hfc-f8p6. It covers all 13 groups,
including the original nine through 1.21.8.
The five groups through 1.20.4 can now be compared with later products
whose class paths include the external LZ4 library. This diagnostic
records the Netty decoder separately from the external classes. It
does not invoke any decoder. Compare with the actual [launcher
inventory](../launcher-origins/README.md) for each game. See the [workflow](../../.github/workflows/build-providers.yml)
for the source pins. A product change requires checking the selection
and updating those pins before collecting new results.

The read-only job uses a fresh product checkout on each host. It checks
the exact selected commit and tree and verifies the Wrapper JAR and
distribution against published checksums before starting Gradle. Gradle
runs with a private home, the repository credential guard, a filtered
environment and no shared cache. Network access to the official tool,
game and library repositories is required. No graph is submitted.

The task resolves the buildscript, compile, runtime and annotation
processor class paths. The report also enumerates the Gradle distribution,
resolved module cache and Loom-generated Maven inputs. It keeps the file
name and SHA-256 of each archive, class counts, nested archive identities
and matching class paths with their hashes. Relocated and multi-release
entries retain their full names. The report contains neither local paths
nor library bytes. Different file names can refer to the same bytes.

The TLS check also covers classes outside known provider packages.
The additive `tls_references` field lists every class with a byte reference
to the internal name of SSLEngine or SSLContextSpi. These include ordinary
callers and descriptors. Inspect the superclass of each recorded class
before identifying a provider. The per-archive limit of 512 MiB of
uncompressed class data includes all nested archives. The existing
256 MiB limit on selected resources and nested archives still applies.

Before Gradle starts, the pinned Java 25 toolchain reads the class headers
in its own module image. The `jdk` field identifies the image, reader and
direct subclasses of the two TLS types. The reader uses a private class
path and does not run product or library classes. Neither inventory
performs a handshake or instantiates an engine.

Use the exact run, attempt, product, collector and platform when comparing
reports. A failed resolution, an unreadable archive or an unexpected
input does not establish provider absence. The inventory measures only
the named scopes in the clean build. It does not describe an installed
client, arbitrary JVM extensions, later plugin code or the provider an
application actually uses. It grants no advisory disposition, security
acceptance or release authorization.

## Product source comparison

For each build target, the collector now also compiles the selected
Git source files twice in private directories. The first invocation of
JDK 25 uses the actual Gradle compile path in resolution order. The
second retains unrelated entries in that order, then appends the
[publisher comparison](../launcher-origins/README.md) archives in
coordinate order. The second path keeps the Loader copy of ASM when
the sample calls for it. The compiler uses the group's Java release,
an empty source path and no annotation processors. The result must
include each top-level class and match every class byte across runs.

The two values per group in [compile-inputs.json](compile-inputs.json)
are SHA-256 over compact ASCII JSON of sorted pairs of file name and
archive SHA-256. The single Loom-generated game JAR can have different
bytes on different hosts. Record it in the original inventory, use the
same file in both invocations and check its exact digest before and
after compilation. Exclude it only from the portable fingerprints.
When reviewing changes, compare the actual inventory with the selected
launcher and loader inputs before updating a fingerprint. Inspect every
removed and added file, including platform classifiers. Additional
network access uses the same pinned Maven and publisher inputs as the
origin check.

The collector never adds the comparison libraries to Gradle or the
game. The private compatibility edits for older Patchy and Guava calls
are absent from this test. Identical mod class files do not establish
compatibility of the game or authorization to ship any replacement.
Use the original integrated builds for product and release checks.

The offline tests use synthetic archives and checked-in selections.

~~~sh
python3 -B -m unittest discover -s tests -p test_build_providers.py
~~~
