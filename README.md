# Third Person Readable Maps

[![CI — mc/26.1-26.2](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml/badge.svg?branch=mc%2F26.1-26.2)](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml?query=branch%3Amc%2F26.1-26.2)

A client-side Fabric mod that renders filled map contents on maps held in third-person view. Maps follow the holding arm, with layouts for the main hand, off hand, and occupied opposite hand, including left-handed players.

Earlier `0.0.2` verification records apply only to those artifacts; the `1.0.0`
JAR needs its own source-bound and installed-client validation.

## Requirements and installation

Build from source, or download and extract an artifact from a successful
[branch CI run](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml?query=branch%3Amc%2F26.1-26.2). CI artifacts are development builds;
mod version `1.0.0` has not yet been publicly released.

- Minecraft **26.1, 26.1.1, 26.1.2, and 26.2** and Fabric Loader **0.20.1 or newer**.
- Java **25 or newer** to play. Fabric API is not required.
- Copy `third-person-readable-maps-<version>-mc26.1-26.2.jar` into the client
  instance's `mods` directory, then launch its Fabric profile.

Your client must have received the map data to display its contents. The server
does not need the mod. Mod ID: `thirdpersonreadablemaps`.

## Build from source

Install **Python 3** and a **Java 25 JDK**, with `JAVA_HOME` pointing to it or its `bin` directory
on `PATH`. CI pins Eclipse Temurin **25.0.5+8**. The committed Gradle **9.9.2**
wrapper downloads and verifies Gradle; no separate Gradle installation is needed.
The BOM runtime controls require a Java runtime that honors
`-Dfile.encoding=windows-1252`; an incompatible runtime fails the explicit
charset precondition. Use the pinned Temurin build when reproducing CI.
Network access is required for Gradle, Minecraft, and Fabric dependencies.
Fabric Loom **1.19.3** and Fabric Loader **0.20.1** are pinned in `gradle.properties`.

Build and runtime use Java 25. Minecraft 26.x ships unobfuscated; Loom's
standard `jar` task produces an official-namespace distributable. One JAR supports
all four listed versions. It is incompatible with 26.3's changed rendering API.

`build/libs/` contains raw candidate output; use the validated local bundle
described below for a local handoff.

```sh
# Linux
python3 scripts/local_build.py --validate
```

```bat
:: Windows Command Prompt
python scripts\local_build.py
```

Alternatively, run `Build-Windows.bat` by its full path from any directory.

In Windows PowerShell from the repository root, run `.\Build-Windows.bat`. The raw candidate output is
`build/libs/third-person-readable-maps-<version>-mc26.1-26.2.jar` (currently `1.0.0`).
Build-only success does not publish a validation receipt. Generated candidate
files stay under `build/`; recovery copies and validated bundles stay under
`.local-validation/`, outside Gradle clean.

The API verifier checks the exact Mixin target and packaged game/Blaze3D member
references against all four advertised versions, using Mojang manifest hashes.
It requires Python 3 and network access and runs on both Linux and Windows CI.
On Windows use `python scripts/verify_supported_apis.py --jar build/libs`.
This individual API command is diagnostic; use the `--validate` helper to
publish a validated local bundle.
These static checks do not establish graphical correctness or identical runtime
libraries across the four versions.

## Validation and contributions

Open game-specific PRs against `mc/26.1-26.2` and coordination PRs against `main`.
Port shared changes to each affected maintenance branch in separate reviewed PRs.
CI runs clean Java 25 builds on Linux and Windows, validates the Gradle wrapper,
and checks Fabric metadata, the packaged MIT license, Java bytecode, mapping
namespace, and the Mixin target signature. It retains JARs and verification reports.
A Gradle build does not run the Python fixture suite or the cross-version API
verifier. For local product validation, use Java 25 and Python 3;
the wrapper and API checks require network access to Gradle, Mojang and Fabric.
The common local helper runs Wrapper preflight before Gradle. Full validation
runs packaged-JAR negative controls on both platforms, as well as the required
unit, Knot/Mixin and supported-API gates.
Real Knot/Mixin checks run separately from offline static unittest discovery.
Provision the pinned fixture JARs once; subsequent runs verify the cached bytes
and do not contact Fabric Maven. Set `MIXIN_RUNTIME_ARTIFACT_DIR` to choose the
cache, and set `MIXIN_JAVA_<major>_HOME` for each runtime required by the
[fixture matrix](docs/verification/linkage-contract.md). `JAVA_HOME` selects
the Java 25 build compiler. Missing or corrupt fixture inputs fail the check.
For an offline run after provisioning, use the same cache and run
`python3 scripts/run_mixin_fixture_matrix.py` on Linux, or
`python scripts/run_mixin_fixture_matrix.py` on Windows.
Run full local validation from the repository root:

```sh
# Linux
python3 scripts/local_build.py --validate
```

```powershell
# Windows PowerShell
python scripts/local_build.py --validate
if ($LASTEXITCODE -ne 0) { throw 'Local validation failed' }
```

`Build-Windows.bat --validate` invokes the same helper. Put the helper's
`--validate` option first; subsequent arguments are forwarded to Gradle.
`--dry-run`/`-m`, `--help`/`-h`/`-?` and `--version`/`-v` retain existing
outputs and receipts and do not publish a new validated bundle.

The helper serializes its invocations with an OS-held checkout lock. Before a
real build's preflight it atomically moves the whole previous `build/` tree to
`.local-validation/recovery/<attempt>/previous-build/`; it never recursively
deletes the old JAR/report pair. A filesystem refusal stops the attempt before
Gradle, preserving the previous tree. Failed candidates are similarly moved to
`rejected-build/` when the filesystem permits it. `latest-attempt.json` records
success, failure, recovery paths and any refusal to withdraw locked output.
Do not use raw-file presence as evidence that the latest attempt succeeded.

Only `--validate` success publishes an immutable bundle under
`.local-validation/validated/<attempt>/`. Use its `files/libs/` JAR together
with `receipt.json`, which binds the local source manifest and copied JAR/report
hashes. Source or JAR changes during the gates refuse publication.
`last-validated.json` identifies the last successful bundle and its receipt
hash; it is explicitly historical if a later attempt failed. Earlier bundles
and recovery copies remain available until the operator deliberately removes
them. Direct Gradle invocations and other tools that ignore the helper lock
are not serialized by this helper and produce candidate-only output.

The lock and recovery protocol require Python to start. A missing Python or a
locked filesystem cannot create a fresh success receipt; any remaining raw
files must still be treated as candidates. These local receipts do not grant
security, installed-client, hardware-GPU, multiplayer or release acceptance.

The wrapper check compares its JAR and configured distribution checksum with
Gradle's published checksums; Gradle verifies the downloaded distribution. CI
also validates the wrapper using its pinned Gradle setup action. These commands
check the packaged JAR but do not replace installed-client or graphical testing. The [linkage verification contract](docs/verification/linkage-contract.md)
describes the supported and rejected bytecode patterns.

For graphical checks, run the Wrapper preflight first, then `./gradlew runClient` (Windows: `.\gradlew.bat runClient`)
on a machine with graphics support. Check filled maps in each hand, both maps,
an occupied opposite hand, both dominant-arm settings, missing map data, arm
movement, and unchanged first-person behavior. CI does not verify visual rendering;
installed-client and graphical evidence for every supported version remain release gates.

Report bugs in the [issue tracker](https://github.com/skyRolly/third-person-readable-maps/issues), including Minecraft, Fabric Loader,
Java, and mod versions, reproduction steps, and the relevant client log.

## Dependency maintenance and security

The dependency inspection job resolves Gradle dependencies and retains a snapshot
for 14 days. Uploading it does **not** submit it to GitHub's Dependency Graph.
Weekly Dependabot version-update configuration is owned by `main`; security alerts
on the default branch do not provide equivalent coverage for this branch.
Central OSV auditing reports maintenance dependencies and game runtime manifests.
See the [monitoring record](https://github.com/skyRolly/third-person-readable-maps/blob/main/docs/dependency-monitoring.md)
and [advisory ledger](https://github.com/skyRolly/third-person-readable-maps/blob/main/docs/security-advisories.md) for coverage,
individual dispositions, and unresolved risks.

Minecraft supplies libraries such as Netty, Log4j, Guava, and LZ4 to the client
runtime through Loom and its version manifests. These are not bundled in the mod
JAR. Compatible upstream fixes require review; arbitrary overrides in this mod's
build do not safely patch an installed game's libraries.

## Compatibility and release status

`mc/26.1-26.2` is an established maintenance branch. Version `1.0.0` remains unreleased.
A coordinated release uses one `X.X.X` tag and three game-specific JARs, with
reviewed source revisions, runtime evidence, provenance, checksums, and independent
approvals. See the [compatibility record](https://github.com/skyRolly/third-person-readable-maps/blob/main/docs/compatibility.md)
and [release guide](https://github.com/skyRolly/third-person-readable-maps/blob/main/docs/releasing.md).

Licensed under [MIT](LICENSE).
