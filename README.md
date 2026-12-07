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
- From CI, copy the extracted `selected-artifact.jar` into the client instance's
  `mods` directory. From a source build, use the validated
  `third-person-readable-maps-<version>-mc26.1-26.2.jar`. Then launch its Fabric profile.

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

`Build-Windows.bat --validate` invokes the same helper. Put `--validate` first.
Linux and Windows are the supported local validation hosts. Windows builds
require native 64-bit AMD64 Python on AMD64 Windows with `IsWow64Process2`
support. Native ARM64 Windows, x64 emulation on ARM64, and 32-bit Python are
unsupported; preflight rejects them before checkout state or previous output
changes. This build-host restriction does not change the declared Minecraft
versions. Linux builds require Python 3.9 or newer and GNU libc with
working `pidfd_spawn` support (glibc 2.39 with the upstream BZ 31695 exec-failure
fix, or a later release). A POSIX host without
Linux child-subreaper containment, a matching procfs PID namespace, non-reaping
waits, and retained-pidfd signaling and waiting is refused before build journals
or outputs change. The initial Linux probe records a separate cleanup intent
under the checkout lock before creating a process. An unconfirmed or interrupted
probe leaves `.local-validation/host-preflight.json` in place and prevents a new
probe until an operator independently reconciles its owner; the recovery
procedure below covers a lost owner and a full-host restart. Daemon control
uses the corresponding marker beneath `.local-validation/daemon-control/`.
The Linux probe requires `os.pidfd_open`,
`os.P_PIDFD` and `signal.pidfd_send_signal` with kernel support (Linux 5.4 or newer),
and a native syscall policy that permits atomic process creation with a pidfd.
It also requires Unix socket descriptor transfer with `sendmsg`, `recvmsg`,
`SCM_RIGHTS` and `MSG_CMSG_CLOEXEC` so the child can transfer its own process handle.
The packaged API verifier's macOS library model does not establish
macOS build-host support.

The helper locks the checkout, captures source bytes in a private workspace, and
runs the clean build and every required gate against that captured copy. The
source copy is read-only. Generated caches remain outside its source manifest.
The build must produce exactly one candidate JAR and both current positive
reports, `mixin-target.txt` and `mod-jar.txt`, before the separate unit, runtime,
negative-control and API gates can establish a validated bundle. Each gate checks
the private source, candidate and positive-report identities again. The captured
repository files cannot be replaced by temporarily editing the live checkout.
External configuration, absolute paths in build logic and tools that bypass the
helper remain outside this source-copy guarantee.

For full validation, task exclusions (`-x`/`--exclude-task`), command-line init-script options,
source/project switches, and a standalone `--` option separator are refused.
Use the full spellings of cache directory options. `GRADLE_USER_HOME`,
`--gradle-user-home`/`-g`, `--project-cache-dir`, and
`MIXIN_RUNTIME_ARTIFACT_DIR` may select dedicated generated caches, including
checkout-local caches. In-checkout cache paths cannot cover the checkout, tracked files,
protected source directories, or a directory containing Gradle properties/init
scripts. Cache paths must be declared through those supported settings instead
of hidden in JVM options. Source scan failures and unsafe cache layouts fail
before the previous build is moved.
User-home initialization scripts outside the checkout still run according to
Gradle's normal behavior and remain outside the receipt's source claim.
Relative Java homes, runtime homes and `PATH` entries are resolved against the
original checkout before the helper enters its private build directory.

Relative PATH entries are refused before output changes when rebasing them
would introduce a path-list separator from the checkout name; use absolute
PATH directories and explicit Java homes in that case.

On Windows, the helper launches the verified Gradle wrapper JAR through native
Java. Parsed Gradle arguments containing `&`, `|`, spaces or quotes remain data.
`JAVA_HOME` is authoritative; otherwise the helper searches `PATH` for
`java.exe`. `JAVA_OPTS` and `GRADLE_OPTS` support native double-quote/backslash
argument syntax. Shell expansion, Java argument-file indirection and alternate
main-program selectors are outside that supported option subset.

`--dry-run`/`-m`, `--task-graph`, `--help`/`-h`/`-?`, `--version`/`-v`,
`--status`, and `--stop` skip the helper's output migration and publish no new
validated bundle. Gradle still runs in the live checkout: configuration code,
plugins, user-home configuration and explicitly supplied init scripts can write
outputs or other files accessible to the account. Preview completion therefore
does not certify that existing output or receipt bytes were preserved.
The narrow `--stop` operation, with optional logging flags, `--console`,
`--offline`, `--no-daemon`, or `--gradle-user-home`,
uses its own `.local-validation/daemon-control/` lock and journal. It can stop
Gradle daemons while an ordinary invocation holds the checkout lock or its journal awaits cleanup
reconciliation. It neither clears those journals nor authorizes another build;
commands that include task names or unrelated options still use the normal gate.
An ordinary build or preview holds the daemon-control lock while reconciling its
journal and completing the initial Linux probe. Stop admission checks the main
probe marker under that same lock. The lock is released after the probe, so an
independent stop can still run while the ordinary checkout lock remains held.
An active stop or an earlier stop without cleanup proof therefore blocks a new
invocation at that admission point. The lock does not serialize every later
Gradle launch with stop. Stopping a daemon used by an already-running invocation can
make that invocation fail; each operation retains its own cleanup evidence.
Recognized preview abbreviations use the same behavior. Preview profiling is
refused because Gradle can write reports even when task actions are skipped.
Supervised builds and previews refuse `--daemon` and enforce `--no-daemon`
after forwarded options, so a reused external daemon cannot outlive cleanup.
For an ordinary build without `--validate`, the
previous whole `build/` tree is moved to
`.local-validation/recovery/<attempt>/previous-build/` after wrapper preflight
succeeds and immediately before the new build. A refused Wrapper check leaves
the old raw output in place. If cancellation arrives after migration but before
any build worker starts, the helper restores the old tree only with explicit
no-worker proof (or before entering the supervisor) and an absent destination.
The restore uses an atomic no-replacement rename; a competing output path or
an unavailable filesystem operation keeps the old tree in recovery.
Uncertain or already-started workers keep the old tree in recovery.
A filesystem refusal preserves that tree and stops the build. Failed candidate
output is moved to `rejected-build/` when possible. A known prelaunch failure or
an empty cleanup proof for that build step never authorizes withdrawal of a
competing live output tree. Recovery data is explicitly
unvalidated; its originating attempt status is recorded for diagnosis.
The journal records raw-output migration intent before the rename. On restart,
an interrupted move with no admitted build worker restores the retained tree
only to an absent destination. A conflicting live tree is preserved and blocks
automatic reuse. If a worker was admitted, its exact cleanup receipt is also
required; a started worker's receipt does not prove ownership of the current
live directory after caller loss. Such interrupted output transitions require
independent reconciliation before another build can replace the journal or
prune the retained output. Direct Gradle invocations and other writers do not
participate in the helper's checkout lock; ordinary raw output is not an
exclusive or independently authenticated producer workspace.

During full validation, the helper keeps any existing live `build/` tree in
place while Gradle builds and checks the private workspace, including after a
failed validation.
After the validated bundle commits, the helper may promote the private raw tree
only to an absent destination with an atomic no-replacement rename. Existing or
concurrently created raw output stays untouched; the validated bundle remains
the authority for selecting the newly validated JAR.

Only successful full validation publishes
`.local-validation/validated/<attempt>/`. Use the JAR in its `files/libs/`
directory with `receipt.json`. The receipt binds the captured source manifest,
the exact copied candidate and both positive reports. It also hashes the
private build's reports and any test-results directory, retained inside the
same bundle before private workspace cleanup. CI uploads these attempt-specific
diagnostics separately from the earlier ordinary build's paths. Its timestamps
use UTC.
The final bundle rename is the publication commit point. A later pointer,
journal or raw-output promotion failure does not revoke that committed bundle;
later invocations retry bookkeeping repair, including a verified bundle carried
by a newer ordinary attempt. `last-validated.json` points to
the last successful bundle and is historical after a later failed attempt.
`latest-attempt.json` records the most recent real attempt. Preview ownership is
recorded separately in `latest-preview.json`, without replacing the real attempt.

Cancellation stops and reaps the owned process tree before cleanup is recorded.
On Linux, each runtime has an independent child-subreaper guardian. It owns and
reaps descendants, including workers that create another session, before the
runtime returns. An outer guardian provides containment when a nested owner dies.
On Windows, a shared native process owner retains each descendant's creation
handle and waits for kernel exit before acknowledging cleanup. Nested steps
wait for their own complete subtree, with kill-on-close Job Objects as fallback
containment. Ctrl+Break uses the same deferred cleanup path as Ctrl+C. Linux
preflight checks the procfs namespace hierarchy, actual subreaper activation and
non-dumpable child visibility before moving output. Native spawn returns a
parent-owned pidfd for the original probe before the separate child-handle
handoff. After native spawn returns, readiness and cleanup have deadlines,
including when the probe stops or exits before handoff. The retained birth
pidfd binds escalation and exit proof without reopening a numeric PID. The
native process-creation call itself is not a bounded operation.
The probe passes only `LD_LIBRARY_PATH` when it is set, allowing the selected
shared Python interpreter to load its libraries. Credentials, `PYTHON*` settings
and loader injection settings are excluded; Python still runs with `-I -S`.
Guardian and signal-reset Python processes also start in the caller directory
with that minimal interpreter environment. The requested worker directory and
environment are transferred separately through an inherited anonymous
descriptor. The local helper and fixture matrix anchor caller-relative loader
directories before changing directory. Relative or empty entries are refused
when the caller directory contains `:` or `;`, because those characters cannot
be encoded as one loader search directory; absolute and leading origin-token
entries remain unchanged. An entirely empty `LD_LIBRARY_PATH` remains empty;
only empty entries inside a nonempty list denote the caller directory.
CLI status output is best effort. After work and cleanup finish, a failed final
status-stream flush cannot replace the build exit status with an interpreter
shutdown error; active workers retain their original output descriptors.
Journaled local steps publish cleanup receipts; ordinary matrix
runtimes acknowledge cleanup without writing a receipt file. A missing
cleanup receipt blocks reuse of an interrupted attempt until it is reconciled.
Incomplete Windows output delivery still fails the step. An authenticated
subtree result can retain its cleanup receipt only after the local connection,
exchange thread and relay resources finish cleanup; a live thread or failed
native close still withholds the receipt.
Windows pipe acquisition owns its native open attempts within the connection
deadline. Positive no-request refusal or completely closed pre-request
resources can establish an empty receipt; unknown native acquisition, handle
transfer or close outcomes cannot. Cancellation before request admission sends
no worker request, while cancellation after admission requires the actual
subtree result.
Relay read and write errors remain secondary to an acknowledged worker timeout,
cancellation or launch failure. If an output destination stays open without
reading, the helper requests cancellation through each relay's original thread
handle and still waits for thread and resource cleanup. An accept that remains
pending after its deadline retains the original operation and active pipe handle
and withholds cleanup proof.
The helper tests receipt publication before moving the previous build. If cleanup
cannot be proved after launch, it keeps the workspace and output in place and
records `cleanup-unresolved`; it does not withdraw, delete or prune those files.
Uncatchable termination of the containment guardian itself still needs an outer
supervisor; these receipts are not a machine-wide execution attestation.
They also do not authenticate a producer against malicious code already running
as the same build account. That code can modify account-writable state; hostile
builds require a separately protected outer supervisor and evidence store.

For a recovery refusal, inspect `.local-validation/latest-attempt.json` and
`.local-validation/latest-preview.json`, plus
`.local-validation/daemon-control/latest-preview.json` when a stop was attempted.
An `active_step.completion_relative`
identifies the expected cleanup receipt relative to the directory containing its
journal: `.local-validation/` for ordinary build and preview journals, and
`.local-validation/daemon-control/` for the independent stop journal. Do not
delete a journal or invent a receipt while its workers might still run. Wait for
the owning guardian to finish, then retry so the helper can verify and clear the
reference. If the guardian was also killed or cleanup failed, an operator must
first stop and independently account for the retained process tree, then archive
the affected state and output before starting a fresh attempt. An absent receipt
does not prove that no process started. The refusal reason is printed without
including caller-controlled argument values.

An initial Linux probe can fail before any build journal exists. In that case,
preserve the blocking `host-preflight.json`, including the daemon-control copy
if present. That intent does not retain a usable pidfd after its caller exits.
The following operator procedure does not invent a missing cleanup receipt:

1. Stop new helper invocations and archive the complete `.local-validation/`
   tree, its journals, receipts and recovery metadata, together with existing
   raw `build/` output. Keep the original records and the refusal diagnostic.
2. Obtain independent proof from the surviving outer process owner that the
   affected process tree and resources have stopped. If no such owner survives,
   a controlled restart of the entire host or VM kernel eliminates processes
   from that earlier kernel. Record the operator's confirmed restart boundary;
   restarting only the CLI, shell or an unverified container does not establish
   it. An elapsed timeout, missing numeric PID or a later successful probe is
   not sufficient proof.
3. After that proof and with no helper running, archive the affected blocking
   marker outside the active state directory before removing it from that
   location. Preserve the incident evidence and a note describing the proof and
   recovery time. Existing build or preview journals still require their own
   reconciliation; do not delete them or forge `stopped-and-reaped` receipts.
   If those old journals cannot be reconciled, retain the entire archived
   incident and use a fresh checkout after the same independently proved
   process reset.
4. Run a new validation from the recovered or fresh checkout. A reboot or
   marker removal does not certify the previous build, restore a lost original
   handle, or turn the old attempt into a success.

Malformed older preview metadata is retained for reconciliation while other
independently verified preview history can still be pruned. Unconfirmed records
consume the retention allowance and are never deleted to manufacture cleanup.

Managed history retains up to three recovery attempts and three validated
bundles, preserving the active attempt and last successful bundle. A workspace
and its recovery metadata are one retention unit. A 2 GiB total history budget
can prune older unprotected entries; protected data exceeding the budget must be
archived before another build. Archive evidence that must be kept longer.
Preview bookkeeping has a separate three-attempt bound and does not prune build
recovery. Old history is renamed out of the managed namespace before recursive
deletion. Abandoned initialization, bundle and retired-history staging are reclaimed under the
checkout lock only after the previous owners have been reconciled.

CI selects the distributable from the latest committed validation bundle and
rechecks its receipt. A stale `running` journal can select only its own committed
bundle with no active step. The verified bytes are staged under a fixed filename
so literal JAR names containing glob characters remain uploadable.
A mutable raw `build/libs/` copy or a historical success
after a newer failed attempt cannot be selected for that upload.

Helper-owned logs and receipt arguments redact forwarded values and do not print
full command lines. Gradle, JVM and fixture output can still contain values they
choose to print; this is not comprehensive log sanitization. External Gradle/JVM
configuration and other tools that bypass the checkout lock remain outside the
receipt's source claim. The receipt establishes local code validation only;
security, installed-client, hardware-GPU, multiplayer, independent review and
release acceptance remain separate requirements. No PR is merged automatically.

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
