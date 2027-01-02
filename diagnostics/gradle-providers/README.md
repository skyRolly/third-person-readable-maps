# Build provider inventory

This diagnostic answers a narrow question. Which build inputs supply
the XML, native TLS and LZ4 provider classes relevant to GHSA-4qhr-g3c6-fcfx,
GHSA-4g8c-wm8x-jfhw and GHSA-mj4r-2hfc-f8p6? The nine groups include
the original seven XML and TLS selections plus 1.19.3 and 1.19.4-1.20.4.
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

The offline tests use only synthetic archives.

~~~sh
python3 -B -m unittest discover -s tests -p test_build_providers.py
~~~
