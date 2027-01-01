# Comparing the logging providers for Issue 45

Use the [read-only workflow](../../.github/workflows/launcher-logging.yml)
to check a possible publisher update without editing a launcher, updating
the game, replacing a JAR in the mod or sending a test message. It runs on
a matching, same-repository PR to main or on a manual run against main.
The [class origin sample](../launcher-origins/README.md) remains separate.

The 48 selected games use 13 distinct combinations of Java component,
launcher logging XML and ordered provider libraries. In each OS job a
private JVM reads each distinct combination once. Another 12 JVMs check
the corresponding aligned combinations. Only the publisher's XML layout
provider, Log4j API and Core, and any SLF4J API and bridge are present.
The reader inspects the SLF4J factory as well as the root appenders. It
requires the expected factory, patterns, layouts and source archives.
A working layout alone would not establish the SLF4J binding.

- The selected inputs must agree with the active audit, launcher and
  [original configuration records](../../docs/version-consistency-1.0.0/current-validation/default-logging-2027-01-01/README.md).
  The old Linux results retain their original dates and scope. They
  supply expected providers, layouts and file identities only.
- The comparison uses the three pinned Maven Central Log4j 2.26.1
  archives as applicable. Keep API and Core together. When SLF4J is
  present, compare using its 2.0.17 API already supplied in later games
  and the matching Log4j SLF4J 2 bridge. Do not add a bridge to a game
  without one. Keep the same publisher layout provider and XML.
- Both sets use the same pinned Mojang JVM per OS and component. The
  launcher manifests, files, XML and libraries are verified before use.
  The configuration reader is compiled for Java 8 by JDK 25. Each child
  has a fresh working directory, an explicit class path and a minimal
  environment. Linux also applies the preserved socket filter. No
  equivalent socket filter is claimed for Windows.

The reader requires a started logging context before emitting the result
header. Both Java readers emit UTF-8 records so the comparison can check
exact archive paths on either platform. Both CI jobs use a non-ASCII
temporary path. The report retains the byte count and SHA-256 of startup output
and the digest of the entire stream. The job prints the size and digest
when this happens. Raw messages remain private. Missing or duplicate
headers, misplaced records, extra lines in the result and missing or
changed provider identities fail the measurement.

For a local check, use an x64 Linux or Windows host, an executable local
temporary filesystem, Python 3.10 or newer, and JDK 25 in JAVA_HOME.
Linux needs libseccomp.so.2. Allow space for six private runtime images
and HTTPS access to the Mojang and Maven Central sources. Run from a
clean checkout. The following command uses Bash.

    python -IB diagnostics/launcher-logging/compare.py --source "$(git rev-parse HEAD)" --output ../logging.json

The JSON maps each game to the selected and comparison case IDs and
records the source, run, attempt, input hashes, JVM versions and provider
identities. It is the only uploaded file. The reader initializes logging
in the temporary directory. It never loads the game, Fabric, another mod
or a supplied world. Successful results do not verify gameplay, indirect
uses or arbitrary logging calls. They cannot clear any of the 24 Log4j
matches, substitute for production observations or authorize a release.
