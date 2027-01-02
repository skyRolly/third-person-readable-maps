# Launcher class origins for Issue 45

This read-only diagnostic answers a narrow question. Can the Java component
selected by the publisher define the sampled classes from the recorded
client and library archives on this OS? It checks a marker per applicable
reviewed archive and per selected embedded Netty module. It verifies the
full originating archive and marker bytes.
The stock sample reads selected Linux native resources without loading them
and records the coordinates excluded on that host. Separate comparisons
below also inspect macOS resources without loading them.

The existing security consumers, production authorization, product builds
and audited launcher inventories are unchanged. Neither a passing origin
sample nor a repository input review proves safe runtime behavior. The
diagnostic does not run Fabric, the mod, the client entry point, multiplayer
or the security experiments. It is a bounded Java class loader sample.
It does not model all launcher arguments, transformations, or dynamic calls.

## Current inputs

The sample joins 13 product commits and 48 launchers to the active reports
and the [distribution review](../../docs/version-consistency-1.0.0/current-validation/dependency-review-2026-12-31/README.md).
It checks that each runtime package with a match is represented. The index
review on January 1, 2027 UTC identified eight different OS/component
manifests compared with the [retained November index](../../docs/dependency-evidence/critical-reachability-2026-11-21/log4j-mojang-runtime-2026-11-22/metadata/all.json).
The older observations still identify the older sources.

| Java component | Games | Linux | Windows x64 |
| --- | ---: | --- | --- |
| jre-legacy | 14 | 8u202 | 8u51-cacert462b08 |
| java-runtime-alpha | 2 | 16.0.1.9.1 | 16.0.1.9.1 |
| java-runtime-beta | 3 | 17.0.21.1-1 | 17.0.21.1-1 |
| java-runtime-gamma | 10 | 17.0.21.1-1 | 17.0.21.1-1 |
| java-runtime-delta | 14 | 21.0.13.1-1 | 21.0.13.1-1 |
| java-runtime-epsilon | 5 | 25.0.5.1-1 | 25.0.5.1-1 |

The runtime index can change independently of one component. Each selected
entry must still match its version, manifest hash and file inventory hash.
For a new review, verify the public HTTPS manifest size and SHA-1, compute
its SHA-256, then check every raw file by size and SHA-1. Hash the ASCII JSON
object mapping each regular path to its file SHA-256, using sorted keys and
compact separators. Directory and link entries are covered by the complete
manifest digest. This initial comparison read 1,291 distinct raw objects.
The installation checks the raw file set again before using the executable.
Keep prior lock files in history. Do not copy a new digest from a failed run
without reviewing the publisher metadata and source changes.

## What the platform record covers

The release table must cite the same metadata URL, SHA-1 and Java major
as the selected audit and launcher. The reader checks the complete library
count and the sorted set of Maven packages before applying OS rules. A
single package URL can cover multiple classifiers. Every classifier of a
reviewed package must appear in the reviewed archive list, even on a host
that excludes the entire package.

For each game, `audit_matches` maps a package URL and advisory ID to the
original blocking flag. The group, URL and ID together identify the
finding. An OS exclusion never removes a finding. A native marker means
the archive resource was read. It does not imply loading a native library
or running code for a different CPU.

For the 19 games with netty-all, `embedded_modules` also records each
module URL, parent coordinate, scope, marker, SHA-256 and advisory flags.
The parent is on the class path once. No component JAR is added. The
[marker list](netty-markers.csv) uses the first sorted top-level class
under io/netty in each byte-matched component, excluding package-info.
To regenerate it, first reproduce the full [class comparison](../../docs/version-consistency-1.0.0/current-validation/netty-coverage-2027-01-01/README.md).
A module with no matches still needs a marker. The reader rejects missing
or duplicate matches, versioned marker replacements and conflicting
companion classes. A defined marker proves only its own origin.

The [companion pins](companions.json) cover 429 additional library archives
across Linux and Windows. The reader checks 306 on Linux and 382 on Windows.
It hashes each selected archive, then reads its ZIP directory for a second
copy of a marker used in the same game, including versioned copies. These
archives stay out of the marker loader. Repeated legacy entries may share the
same Java artifact only if the download descriptors agree. The sample does
not inspect separate native extraction payloads, third-party mods or a
user's local installation.

The per-game `companion_class_overlaps` list records shared class names
between each reviewed library and the companions selected for that OS.
Each pair names both coordinates and their zero-based positions in the
launcher manifest. Repeated companion entries use the first applicable
position. The archive digests are in `markers` and `checked_companions`.
The comparison includes versioned class names under their base paths
and omits module descriptors. It reads ZIP directories only.

For example, 1.14 through 1.16.5 list Patchy 1.3.9 before Netty All
4.1.25.Final and Log4j Core 2.8.1. Four class names overlap with Netty
and one with Log4j. A unique sample marker cannot establish which copy
of another class a running client selects. A conflicting marker still
fails the diagnostic.

For each shared name, the same publisher JVM also checks `overlap_resources`.
It uses a separate resource-only URL loader with no parent and class
definition disabled. Only the verified library and companion archives
containing the name participate, in ascending launcher position. The
reader checks that the first resource and enumeration agree. It verifies
each source URL, archive SHA-256, resource order and entry SHA-256. A
missing, extra, reordered, versioned or changed copy stops the sample.
No extra network request is needed to retain an overlapping companion.

This check distinguishes two different copies even when the same name
occurs in several pairs. It excludes the client archive, transformations,
other class loaders and user overrides. It cannot establish which code
runs in an installed game or change a finding's disposition.

To refresh the pins, use each reviewed launcher's `libraries` entries.
Keep OS-applicable `downloads.artifact` entries outside the marker list.
Require the canonical Maven path at libraries.minecraft.net, matching
declared size and SHA-1, then hash the original bytes with SHA-256. Review
the union of both OS selections before changing the pin file or its digest.
The receipt lists `companion_archives` per game and the verified hashes
under `checked_companions`. A changed file or conflicting marker stops the
sample before it can report success.

## HAProxy class inventory

The `haproxy_classes` field lists HAProxy codec class entries in the pinned
client and each selected library and companion. It includes empty lists and
normalizes multi-release entries to their logical names. This distinguishes
a decoder-only package from one also containing the encoder, including any
second provider on the selected platform. No HAProxy message is processed.
This archive inventory does not determine runtime use, change the advisory
ledger or extend to third-party installations.

## TLS registration and archive inventory

[GHSA-4g8c-wm8x-jfhw](https://github.com/netty/netty/security/advisories/GHSA-4g8c-wm8x-jfhw)
concerns a native engine. Seeing the Netty handler alone does not identify
the engine. The diagnostic reports two separate observations.

- `tls_services` preserves the publisher JVM's ordered provider names and
  implementation names for the `SSLContext.TLS` service. This reads the
  registry after the origin and resource checks. It does not create a
  context or engine, open a key store or establish a connection.
- `tls_classes` lists the Netty handler and three engine adapters alongside
  classes from the `io.netty.internal.tcnative`, `org.apache.tomcat.jni` and
  `org.conscrypt` packages. It includes versioned entries, the client,
  selected libraries and each companion, with an empty list for an archive
  with no match. This part reads archive directories without loading classes.

A registered service is not proof of application selection. An adapter
can be present without its native bridge. A provider can be installed
later or selected outside this registry. The inventory does not cover
custom engines, native extraction payloads, third-party mods, arbitrary
provider packages or a user's installed configuration. Keep all matching
advisories pending until their specific prerequisites are resolved.
This report supplies no production security observation or release authority.

## Optional codec resources

For each selected client and library, `codec_resources` preserves the
exact file names of XML and compression classes, including matches from
versioned entries. Empty lists and excluded archives have different
meanings. The original archive digests identify the bytes examined.
`system_codec_resources` records which of those same resources are visible
to the system class loader on the publisher JVM. The process class path
contains only the reader. No XML or compression provider is requested
or initialized by this lookup. Presence alone says nothing about use.
Absence does not describe extra mods, runtime injection or a different
installation. The diagnostic grants no advisory disposition.

For LZ4, keep the Netty frame decoder separate from the external
LZ4Factory, LZ4FastDecompressor and LZ4Exception classes. A matching
Netty version can have different providers across games. Compare each
archive and publisher JVM with the corresponding [build inventory](../gradle-providers/README.md).
No compressed data is parsed.

## Run

The [workflow](../../.github/workflows/launcher-origins.yml) runs on changes
to the diagnostic, selected evidence, package inputs or runtime tables
in a same-repository PR targeting main. A manual run
targets main only. It verifies the checked out commit before and after the
sample. Each OS retains origins.json with source, run, attempt, component
and marker identities. The three private comparisons have separate reports
in netty.json, cohort.json and callback.json. No JAR is uploaded.

For a local run use a clean checkout, an empty private temporary directory
on a filesystem permitting executables, x64 Linux or Windows, Python 3.10+
and a JDK 25 compiler selected by JAVA_HOME. The origin reader targets Java 8.
The actual reader JVM comes from the verified publisher component. Allow
about 3 GB of network traffic per OS and at least 4 GB of temporary space.
Use a new output file outside the checkout. This example is for Bash.

    python -IB diagnostics/launcher-origins/observe.py --source "$(git rev-parse HEAD)" --output ../origins.json

The origin reader needs public Mojang metadata, objects and libraries.
The optional comparisons also use pinned files from Maven Central.
Redirects, unknown platforms, changed pins, missing markers and incomplete
samples fail. Only transient network errors have bounded retries. A child
gets a fresh environment without inherited JVM options, class paths or
runner credentials. Class definitions use initialization disabled and
require the exact URL loader and code source.

## Legacy Netty update comparison

The origin workflow also writes a separate compatibility record. The two
legacy distributions accounted for 284 blocking component matches across
19 launchers before the [buffer review](../../docs/version-consistency-1.0.0/current-validation/hello-review-2027-01-01/README.md).
The review left 275 of these matches blocking. No mod bundles these updated libraries.
This comparison neither replaces publisher files nor changes the selected
inventory, any advisory disposition or release authorization.

The first Bootstrap class selected from Patchy 1.3.9 calls a Map overload
absent in the newer transport module. The [source addition](legacy-options.java.inc)
uses the newer implementation's ordered option snapshot and array setter.
It adds one package-private overload in a temporary source copy. It does not
reimplement option handling, alter Patchy, change lookup order or catch
exceptions from the current setter.

| Games | Publisher Java | Patchy | Original netty-all | Expected result for this API |
| --- | --- | --- | --- | --- |
| 1.14 through 1.16.5 | 8 | 1.3.9 | 4.1.25.Final | Original resolves. Unmodified 4.1.142.Final lacks the overload. The addition restores resolution. |
| 1.17 and 1.17.1 | 16 | 2.1.6 | 4.1.25.Final | The array entry resolves without the addition. |
| 1.18 and 1.18.1 | 17 | 2.1.6 | 4.1.68.Final | The array entry resolves without the addition. |
| 1.18.2 | 17 | 2.2.10 | 4.1.68.Final | The array entry resolves without the addition. |

To include the comparison locally, use the normal origin command with
`--compare-netty netty.json` and a separate, new output path. It also needs
Maven Central access for four pinned 4.1.142.Final modules and the transport
source archive. The source member must match the SHA-256 of the
[tagged AbstractBootstrap.java](https://github.com/netty/netty/blob/netty-4.1.142.Final/transport/src/main/java/io/netty/bootstrap/AbstractBootstrap.java).
The result stores this digest in `upstream_source_sha256` and the checkout
commit separately in `source`. The `origin_sha256` field binds the exact
companion report from the same job.
JDK 25 compiles the private source and control with annotation processing off
and Java 8 as the target. Each distinct runtime and Patchy pair is checked
once. All four retain the original Patchy archive first. The link control
does not initialize the Bootstrap class. A separate Java 8 process uses
only the newer modules, the source addition and in-memory proxies to test
empty and ordered option sets. It opens no channel. No compiled output is
uploaded.

This covers one API boundary. It does not establish full library compatibility,
test native transports, replace a vulnerability assessment, run an installed
client or authorize a different class path. An upstream-compatible distribution
and review of the complete family remain necessary before adoption.

The legacy link control also resolves the inherited EventLoop.execute
method on each runtime. On Java 8 it checks ChannelFuture.isDone and
Future.isDone as well. It requires the JDK declaring interfaces. A scan
of library archives alone cannot resolve these inherited calls.

## Netty platform comparison

The same `--compare-netty` option adds a separate `platforms` section with
its own start and end times. It compares split Netty modules across all
48 launcher selections. The [catalog](netty-platforms.json) pins 32
4.1.142.Final JARs from Maven Central and 15 4.2.19.Final JARs from the
Mojang library service. The command reuses matching private inputs from
the link and cohort comparisons after checking size and SHA-256 again.

For 4.1.25 and 4.1.68 the comparison starts from every verified embedded
component. The native transport and macOS DNS classes move to their
separate Java artifacts. The resource paths in each aggregate select
the companion classifiers. In particular, 4.1.25 has only x86-64 epoll
and kqueue. Adding the Linux ARM archive to that sample changes its
platform coverage. The 4.1.68 sample needs both architectures for epoll,
kqueue and the macOS DNS resolver. For later launchers the sample keeps
the listed modules and classifiers, including those for other platforms.

Each distinct Java component and artifact set runs the existing origin
reader in a separate JVM. The sample uses unmodified archives without
Patchy or the private ABI addition. The reader checks a class or resource
per archive, with an additional file type and CPU header check for each
native resource. It never loads a native transport. The results establish
marker origins only. They do not establish a working network stack,
change a launcher selection or clear a dependency advisory.

## Combined dependency samples

Using all three comparison flags, as in the hosted job, adds a `resolved`
section to `netty.json`. This brings the Netty selections and the
[additional libraries](resolved-libraries.json) into the same private
class loader. It uses the original published files. The two legacy
compatibility edits remain in their separate tests. Each sample checks
archive and marker hashes, unique origins and the exact Java executable.
The empty Guava compatibility JAR uses its Maven properties as its marker.
The additional downloads use the same two repositories and byte checks.

The input sets come from an isolated Gradle 9.9.4 resolution on Linux.
Hosted origin jobs check those sets with the publisher JVMs. They do not
run Gradle or replace the selected product builds. The differences matter.

* Both legacy aggregates need separate Java modules for UDT, serial and
  XML. Resolving their published dependencies adds the UDT bundle, RXTX,
  Aalto and StAX2 to this comparison. The stock absence of Aalto cannot
  be assumed for this class path.
* JSON Smart 2.6.1 pulls in ASM 9.11.1 through Accessors Smart. The nine
  1.21.2 through 1.21.10 samples instead pair JSON Smart and Accessors
  Smart 2.5.2, the first fixed 2.5.x release for
  [GHSA-pq2g-wx69-c263](https://github.com/advisories/GHSA-pq2g-wx69-c263).
  Their ASM 9.7.1 request resolves to the five ASM 9.10.1 artifacts
  selected by Fabric Loader 0.20.1. The reader checks these artifacts
  once per sample. It does not add another ASM to an installed game.
* For 26.3 the inputs include the Guava support artifacts, SLF4J and
  classified native resources in addition to the smaller API exercise.

The combined comparison covers every matched launcher package, including
warnings and matches in the two Netty aggregates. The planner rejects
a replacement if any selected audit already matches that coordinate.
It checks the split modules for an aggregate and follows the move from
`org.lz4` to `at.yawk.lz4`. It does not change either audit inventory.

* For 1.14 through 1.17.1, use HttpClient 4.5.14 with HttpCore 4.4.16
  and Commons Logging 1.3.4 in the private sample.
* For 1.21.2 and 1.21.3, include MSAL4J 1.17.2 and OAuth2 OIDC SDK
  11.18 with the same Nimbus JOSE JWT 10.0.2 as the 1.21.4 sample.
  The origin check reads class identities without invoking sign-in.

These checks only compare known coordinates and observed class origins.
A separate scan of any proposed distribution is still necessary.

To review the selection, take the Netty coordinates for each version from
`platforms.samples` and add its profile's `direct` coordinates. Use a
fresh Gradle 9.9.4 Java runtime configuration with the game's Java major,
standard JVM environment, JAR elements and external bundling. Use Maven
POM and Gradle module metadata from Maven Central, except for the
Mojang LZ4 variant from the publisher repository. Request the exact
classifier for each native. The resolved set must equal the roots plus
`transitive`. The grouped selection digest is SHA-256 of compact ASCII
JSON containing three lists. The first contains one row per version in
profile order with the version, product commit, launcher SHA-256, Java
component and sorted Netty coordinates. The other two are the direct and
transitive lists from that profile. Retain the independent byte and
origin checks when reviewing any new graph.

These comparisons do not validate the complete application class path,
initialize XML services or native code, establish installed compatibility
or change any security disposition.

## One combined Java comparison for 26.3

Use the normal origins command with `--compare-cohort cohort.json` and a
fresh output path. The read-only job uses the same verified Java 25
binary as the 26.3 sample. The [pin list](cohort-26.3.json) specifies
18 original archives. Only the 26.3 APIs are on the compile class path.
The test process has the following replacements and the original
failureaccess and slf4j-api helpers on its private class path.

| Family | Original | Comparison | Source |
| --- | --- | --- | --- |
| Netty, eleven Java modules | 4.2.16.Final | 4.2.19.Final | Mojang |
| LZ4 | 1.10.1 | 1.12.1-mojang | Mojang |
| Guava | 33.6.0-jre | 33.7.2-jre | Maven Central |
| Log4j API, core and SLF4J binding | 2.26.0 | 2.26.1 | Maven Central |

The control checks twelve class origins and two logging factories. It
round-trips a fixed value through a pure Java LZ4 codec and an embedded
channel. Network sockets and native transport classifiers are outside
this check. Both systems verify the SHA-256 of the Windows x64 LZ4 DLL
as data. Windows additionally requires a valid timestamped Authenticode
signature with the pinned Mojang signing certificate. Linux makes no
Windows trust claim. No DLL from this comparison is loaded.

The separate report binds the source commit, job inputs, origins report
digest, compiled control and both sets of archive hashes. This tests a
possible update for a distribution maintainer. It does not change any
game, dependency report, security observation or release authorization.

## Callback compatibility for Guava 21.0

The [desktop review](../../docs/version-consistency-1.0.0/current-validation/guava-desktop-2027-01-01/README.md)
identified five 1.14 clients that call the two-argument
`Futures.addCallback` method. Guava 33.7.2-jre no longer has it. The
[source addition](legacy-callback.java.inc) delegates to the current
three-argument method with the direct executor, as in
[Guava 21.0](https://github.com/google/guava/blob/v21.0/guava/src/com/google/common/util/concurrent/Futures.java).

Use `--compare-callback callback.json` to include the private comparison.
JDK 25 compiles the caller for Java 8 against the selected archive, and
compiles a temporary copy of the pinned candidate source with the addition.
Only the compiler uses the annotation dependencies. Both publisher Java
components selecting 21.0 run the same original, unmodified candidate and
revised candidate controls. The test checks class provenance, the missing
method on the unmodified candidate, immediate and deferred completion
threads, failure, cancellation, and an explicit queued executor. A result
for one library and JVM combination does not imply that all clients in
that combination call this API.

No revised class is installed or shipped. The comparison covers this
specific callback boundary. Guava advisories remain subject to the exact
selected version, inventory and source reviews.
