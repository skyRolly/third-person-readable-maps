# Launcher class origins for Issue 45

This read-only diagnostic answers a narrow question. Can the Java component
selected by the publisher define the sampled classes from the recorded
client and library archives on this OS? It checks one marker per applicable
reviewed archive and verifies the full originating archive and marker bytes.
It reads selected Linux native resources without loading them. macOS resources
are outside both runs. The result records each excluded coordinate.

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

## Run

The [workflow](../../.github/workflows/launcher-origins.yml) runs on changes
to this diagnostic in a same-repository PR targeting main. A manual run
targets main only. It verifies the checked out commit before and after the
sample. The only uploaded file per OS is origins.json with source, run,
attempt, component and marker identities. No product JAR is uploaded.

For a local run use a clean checkout, an empty private temporary directory
on a filesystem permitting executables, x64 Linux or Windows, Python 3.10+
and a JDK 25 compiler selected by JAVA_HOME. The compiler targets Java 8.
The actual reader JVM comes from the verified publisher component. Allow
about 2 GB of network traffic per OS and at least 4 GB of temporary space.
Use a new output file outside the checkout. This example is for Bash.

    python -IB diagnostics/launcher-origins/observe.py --source "$(git rev-parse HEAD)" --output ../origins.json

Only public Mojang metadata, objects and game libraries are requested.
Redirects, unknown platforms, changed pins, missing markers and incomplete
samples fail. Only transient network errors have bounded retries. A child
gets a fresh environment without inherited JVM options, class paths or
runner credentials. Class definitions use initialization disabled and
require the exact URL loader and code source.
