# Default client logging on Linux, 2027-01-01 UTC

[GHSA-qv9r-c865-cp47](https://github.com/advisories/GHSA-qv9r-c865-cp47)
concerns JSON formatting of MapMessage values. Across 48 fresh, offline
JVM processes, no root appender selected JsonTemplateLayout or a JSON
message pattern. The 13 matching occurrences in 11 maintenance groups
cover 34 games. Each still blocks release. The other 14 games have no
match for this advisory.

| Selected configuration | Games | Console | File | Tracy |
| --- | ---: | --- | --- | --- |
| client-1.12.xml | 33 | LegacyXMLLayout | PatternLayout | absent |
| client-1.21.2.xml | 15 | LegacyXMLLayout | PatternLayout | PatternLayout |

The sample reads configuration before game startup. It sends no log
message. It cannot exclude direct formatting calls, changes by the game,
other mods or user settings. It provides no installed-client, Windows,
multiplayer or security acceptance. No audit decision changed. The
[production observation](../../../owner-only-integration-policy.md#production-runtime-evidence)
remains separate.

## Inputs and results

- [Per-version results](layouts.csv) bind the selected commit, Java,
  launcher metadata and Log4j API and core to the output digest.
- [Original records](observations.zip) contain one JSON record and one
  stdout file per game. The paths printed by Java identify the temporary
  files in this run. Use the JSON coordinates and hashes for comparisons
  on another host. The archive SHA-256 is
  `07d87c1d61963288ea083a29d732db6a77915c08c0d16d245aff1584aabc769a`.
- The two job IDs in each record refer, in order, to the read-only
  [main audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53110888886/attempts/1)
  on `629c97263567b9696845e0bfcc09c28ef04dcdcc` and the
  [producer audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53110109140/attempts/1)
  on `3e0d81e51a9cff4517f1989537958f49fc96e3d8`. Both attempts failed
  on the same 318 findings. Their 13 inventory comparisons and 490 scoped
  matches agree. The configuration reads ran locally, separately from
  both audits.

## Method

The inputs came from the selected launcher manifests in the two audits.
The retained Java requirement table has older manifest hashes for 32 games.
Across those revisions the Java component, client download, logging
libraries and logging configuration were unchanged. The Linux JVM images
matched the six [runtime pins](../../../../diagnostics/launcher-origins/origins.json),
including the full file digests.

For each version, check the original game and library archives against
their launcher sizes and SHA-1s, then check their SHA-256s against the
record. Use exactly the listed class path order. This is a bounded class
path. In particular the reader does not start Fabric, supply a mod or
run Minecraft's main class. Verify the XML selected by the corresponding
launcher before loading it. The reader checks the configuration file
identity and reports each active root appender, its layout, the code
sources and the pattern where applicable.

[LayoutIdentity.java](LayoutIdentity.java) was compiled with JDK 25 using
`-proc:none --release 8 -encoding US-ASCII`. The original class digest is
`299543fcb9eecf7b3cc84e1b3a93c390fcbd7b877e78266206fb9ae101066756`.
The [original socket filter source](offline.py.txt) used Linux libseccomp. It applied
only to the child. It does not verify Java or any other input. Each JVM
used a new private working directory and an environment limited to HOME,
TMPDIR, TZ, LANG, LC_ALL and PATH. The classes directory preceded the
recorded archives. The only logging option was the launcher's
`-Dlog4j.configurationFile` pointing at the verified local XML. The same
absolute XML path was the reader's only application argument.
