# Third Person Readable Maps

[![CI - mc/26.1-26.2](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml/badge.svg?branch=mc%2F26.1-26.2)](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml?query=branch%3Amc%2F26.1-26.2)

A client-side Fabric mod that renders filled map contents on maps held in third-person view. Maps follow the holding arm, with layouts for the main hand, off hand, and occupied opposite hand, including left-handed players.

Earlier `0.0.2` verification records apply only to those artifacts; the `1.0.0`
JAR needs its own source-bound and installed-client validation.

## Requirements and installation

Build from source, or download and extract an artifact from a successful
[branch CI run](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml?query=branch%3Amc%2F26.1-26.2). CI artifacts are development builds;
mod version `1.0.0` has not yet been publicly released.

Before installing a CI JAR, open the log for the exact successful run, attempt
and platform job that uploaded it. Match the intended source commit and tree,
and locate the `build_validation.artifact_export` record for
`selected-artifact.jar`. Calculate the downloaded, extracted JAR's SHA-256 and
byte length and compare both with that record's `sha256` and `bytes` before
copying it into `mods` or launching Minecraft. For a different-tree merge
artifact, use that merge job's own record; do not substitute the head job's
reference. If the matching trusted reference is missing or either value differs,
do not install or run the file. An artifact name or successful CI badge alone
does not verify the download or provide independent release approval.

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

For repeatable build-only candidates, use a fresh private workspace on each run:

```sh
# Linux
python3 scripts/local_build.py --candidate
```

```bat
:: Windows Command Prompt; the batch entry point forwards the same mode
Build-Windows.bat --candidate
```

Put `--candidate` first. The helper runs Wrapper preflight and `clean build`,
then reports the candidate JAR under `.local-validation/work/<attempt>/build/libs/`.
The helper does not move existing public output and keeps this result explicitly
unvalidated. External Gradle configuration, including user-home init scripts,
can still direct build tasks to the live checkout and modify its public output.
The mode does not run the full fixture/API validation suite or publish a validated
bundle. Each retained candidate workspace and recovery record counts against the
managed history budget; preserve complete old state and use a fresh checkout if
protected history reaches that limit.

The following ordinary build commands apply to a fresh checkout without prior
public `build/` output. Automatic displacement of an existing raw tree is
unavailable on both supported hosts. For repeatable builds in the same checkout,
use `--candidate`, or use `--validate` and select its committed bundle. Full
validation requires the complete configured runtime and fixture prerequisites.

```sh
# Linux
python3 scripts/local_build.py
```

```bat
:: Windows Command Prompt
python scripts\local_build.py
```

Alternatively, run `Build-Windows.bat` by its full path from any directory.

In Windows PowerShell from the repository root, run `.\Build-Windows.bat`. The raw candidate output is
`build/libs/third-person-readable-maps-<version>-mc26.1-26.2.jar` (currently `1.0.0`).
Build-only success does not publish a validation receipt. Ordinary candidate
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
Run full local validation from the repository root. This is the supported
repeatable full-validation path while automatic raw-directory movement is unavailable;
the helper does not move existing public raw output and selects each new result
through its own committed receipt. External Gradle configuration can still
direct build tasks to the live checkout and modify that public output:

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
Prior owner proof is checked read-only before another probe can start. Once that
proof permits admission, the new initial probe must finish before old journals,
pointers or raw-output transitions are repaired. The host-probe marker has no
independently recoverable terminal record: caller death after cleanup but before
marker removal can still require the same conservative recovery procedure.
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
The selected Java, runtime and PATH executables, including checkout-local tools,
remain mutable machine inputs. The receipt does not attest the executable bytes
that actually ran.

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
The narrow `--stop` operation, with `--quiet`, `--warn`, `--info`, `--debug`,
`--stacktrace`, `--full-stacktrace`, `--console`,
`--offline`, `--no-daemon`, or `--gradle-user-home`,
uses its own `.local-validation/daemon-control/` lock and journal. It can stop
Gradle daemons while an ordinary invocation holds the checkout lock only when
no admitted step lacks its original verified cleanup receipt. It neither
clears those journals nor authorizes another build;
commands that include task names or unrelated options still use the normal gate.
An ordinary build or preview holds the daemon-control lock through its initial
Linux probe and acquires it again to reconcile stop state and persist each
active-step reference before entering the supervisor. That reference records
admission intent; it does not prove a worker was born. The lock is released
during ordinary worker execution. Stop holds the same lock for its own operation
and refuses promptly when either ordinary journal has an unproved active step.
A later ordinary step also refuses admission while stop holds the control lock.
A completed step's original receipt can permit stop without rewriting its journal.
A separate bounded `journal-access` lock serializes stop's ordinary-journal
reads with atomic journal replacement. It is never held during worker execution.
Failure to publish an admission reference prevents launch. After a successful
worker has its exact cleanup receipt, journal contention can leave a matching
pending completion record in recovery; a later invocation repairs that ordinary
candidate result only after that record reaches `candidate-built`, without
creating validation evidence. For direct ordinary builds without a private-move
certificate, caller loss before `candidate-built` is recorded leaves a `running`
record; present public output then requires independent ownership reconciliation. Before validation publication, both journals must
record the possible-commit transition with no active step. Contention after a
validated bundle commits is a bookkeeping warning. Only eligible workspace
cleanup continues; unresolved move, diagnostic or inner matrix state is retained.
This deliberately narrows stop availability: it does not force-stop an active or
unknown worker. A separate worker-birth acknowledgement protocol would be needed
for stronger availability. Stop never acquires the main checkout lock.
Recognized preview abbreviations use the same behavior. Preview profiling is
refused because Gradle can write reports even when task actions are skipped.
Supervised builds and previews refuse `--daemon` and enforce `--no-daemon`
after forwarded options, so a reused external daemon cannot outlive cleanup.
Automatic raw-output directory movement is currently unavailable on Linux and
native AMD64 Windows. Migration, restoration, promotion and historical certified
move inspection require enforced exclusion of directory membership changes; the
implemented primitives do not provide it. The production capability gate refuses
before movement, ownership-marker creation or certified move intent. An ordinary
build that must displace existing `build/` output needs a fresh checkout. A
recovery-routed ordinary build that would require private promotion is refused
before admitting its Gradle worker. An ordinary build in a fresh checkout with
no public output can proceed. Full validation does not move existing public
output, builds in its private workspace and can commit and select its independent
verified bundle. Unavailable optional raw promotion does not revoke that bundle.
The explicit `--candidate` mode runs a supervised build-only command in a new
private source capture and reports its JARs in that workspace. The helper does
not move public output; external Gradle configuration can still modify it.
Its paired journals record `build_mode: private-candidate` and
`private_candidate_retained: true` before source capture or worker admission;
`validate` remains false. It never invokes the certified mover or substitutes
for a validated bundle. Successful candidate-only attempts remain ineligible for
the validated-artifact selector, and their complete work/recovery units remain
protected and counted against the existing storage budget.
The CLI reports this fixed capability guidance without exposing arbitrary
exception values: `Certified raw output movement is unavailable on this host.
Use --candidate for a private unvalidated build, --validate for a private
validated bundle, or a fresh checkout for ordinary output.`

The native Windows primitive is tested separately: it retains the source
directory with DELETE access and without delete sharing, then renames that
exact handle into a retained destination directory with replacement disabled.
Its existing-file guards prevent the observed payload writes, including through
external hard links. Neither control excludes a new child entry. The native
observation explicitly records `certified_publication_supported: false`; it
supplies no permission for certified raw publication. Linux additionally lacks
the source-object conditional directory rename required by this protocol. A
cooperative checkout lock or a later inventory check supplies neither missing
capability. Historical certificates and unknown moves remain refused on current
hosts; unsupported capabilities do not permit deletion, replacement or same-path
retries. No same-checkout ownership-repair command is provided.

The following retained protocol and cooperative journal controls describe the
required ordering and historical recovery evidence. Their modeled move capability
does not enable production movement. Wrapper preflight precedes raw migration;
a refused Wrapper check leaves old output in place. An initial
`migration-preflight` record can settle before marker preparation without adopting
live output only when its exact records show no admitted step, origin witness
or retained source. A private no-move completion is replayed against its original
workspace and step proof; it does not claim ownership of public output created
by another producer. Public-output branches keep their absence checks.
Once original identity preparation starts, `origin-preparing`
retains partial markers and anchors and refuses automatic recovery. Both exact
attempt records must carry `previous_output_identity` before movement. That
witness binds the original native directory identity, random marker and separately
retained hard-link anchor; restoration cannot certify a replacement tree.
`previous_build_retained` is durable before restoration preparation. The first
private migration intent explicitly records `previous_build_retained: false`.

A permitted no-worker restoration protocol requires the original build-step
no-worker proof, an absent destination and a source-bound move certificate before
native entry. Private promotion additionally binds its exact successful ordinary
candidate or committed validation JAR, including the certificate inventory.
Certificates bind source and destination, native identity, the anchored marker
and complete bytes. Missing proof, changed bytes, both names present or uncertain
native completion retain the complete state. Cooperative controls can recognize
an exact prepared source or completed destination; production certificate
inspection currently refuses at the capability gate. A cleanup receipt never
establishes directory ownership against another producer.

A failed started ordinary worker leaves existing, linked or uninspectable public
output in place and records an unresolved ownership decision. Exact cleanup and
public-path absence can settle its interrupted bookkeeping without moving either
tree; retained historical output stays retained. The current attempt's absence
condition, including an inherited restriction, is rechecked under the checkout
lock, after Wrapper validation and at each admission.
The recovery-routed private ordinary path also checks the unavailable mandatory
movement capability before launch. Its checked absolute cache paths and refusal
of command-line init scripts do not isolate Gradle user-home initialization.
Direct ordinary builds interrupted before terminal candidate bookkeeping cannot
recover ownership of present public output from cleanup alone.
After an interrupted fresh ordinary attempt proves that no build worker was
admitted and no public or retained output exists, its old bookkeeping can settle.
The absence restriction still requires private execution and certified
publication for another ordinary build. Current production hosts refuse that
publication capability before admitting Gradle. Use `--candidate` for private
unvalidated output, `--validate` for a receipt-backed validation bundle, or a
fresh checkout for ordinary public output after cleanup is independently proved.
These modes do not assign ownership of an existing public tree or authorize
deleting the original checkout's recovery evidence.

Certificate preparation is resumable in the cooperative model only with the
exact paired records or their verified predecessor, no admitted certificate,
the original private source identity and original proof. A fresh full validation
may retire an exact, positively unadmitted optional preparing intent after those
checks and committed-bundle proof. It preserves partial preparation and the work
and recovery unit, and never clears an inherited absence restriction. A prepared
certificate or unknown native operation remains fenced. A handled live optional
preparation failure can likewise preserve its bundle and retire only an intent
proved not to have entered the mover. These transitions authorize no deletion or
replacement of either output name. Recognition of an optional validated retry
record can preserve a competing public destination; admitting movement still
requires absence. A verified preparing successor must settle in the public
journal before another retry advances its counter. Failed settlement preserves
the original predecessor witness.

Descriptor-capacity preflight accounts for both concurrent Python/CRT reader
sets, reserved marker entries and 32 bookkeeping descriptors. It does not reserve
all future Windows native HANDLE capacity or guarantee later allocation; actual
file guards and byte checks run again at use. In the cooperative protocol, payload
write guards span final inspection, the native call and completion inspection.
Unknown native results retain process-local guards, directory handles and native
buffers. These controls do not exclude new directory entries or implement
recovery after their owning process is lost.

Every admitted private-output namespace, migration-preparation identity and
original-output witness pins its complete work and recovery unit and any bundle
needed by its proof. Successful modeled movement cannot authorize deleting a
tree later created at the old source name. Malformed or incomplete historical
owner records also remain opaque, retained and counted against the managed
storage budget. They supply no successful-attempt or cleanup evidence. Failed
private validation output stays at its original private location when movement
is unavailable, including refused failed-output withdrawal. Preserve the original
checkout, both raw trees and complete validation state together; independently
reconcile any missing process-cleanup proof before using a fresh checkout.
Atomic retirement of protected history and all its references is not implemented.
The retained journal protocol covers cooperative process interruption on the same
host, not host power loss, deliberate same-account record forgery or arbitrary
ownership repair.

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
If a journal or the last-success pointer records the current attempt's validated
bundle, missing or changed payloads cause refusal, including a stale `running`
journal without its own bundle field. An older carried success cannot replace
that current bundle.
If an attempt could have committed validation and its current bundle is
unavailable, reconciliation also checks its
exact regular recovery record. A recorded current commit cannot fall back to an
older success. An unreadable, malformed or otherwise inconclusive success
pointer or recovery record requires preserving the state until it can be read
and verified. A known ordinary attempt can still repair an auxiliary pointer
using its independently verified carried bundle.
New validation attempts durably record `validation_publication: not-started`
in both exact journals. If both records still precede the mandatory `started`
transition, an unreadable auxiliary pointer cannot obscure a known older verified
bundle. Missing, old, conflicting or partly advanced publication records keep
the stricter possible-commit check. In the cooperative recovery model, a matching terminal record and verified
committed bundle can acknowledge an explicitly completed promotion only after
certificate inspection. Current production inspection refuses at the capability
gate, so an unproved promotion keeps its inherited absence restriction.
After the authoritative bundle verifies, a non-link wrong-type auxiliary pointer
is left untouched with a warning. A linked pointer remains refused.

Cancellation stops and reaps the owned process tree before cleanup is recorded.
On Linux, each runtime has an independent child-subreaper guardian. It owns and
reaps descendants, including workers that create another session, before writing
`<final-receipt-name>.process.json` with status `processes-stopped-and-reaped`.
This process-only proof never authorizes a matrix or local-build retry. The live
caller verifies the guardian PID and observed worker PID/result, confirms guardian
termination and every caller configuration/control close, then alone publishes
the existing final `stopped-and-reaped` receipt. A lost acknowledgement remains
a fatal invocation error even when this complete proof permits a final receipt.
Caller death, a wait that expires before proof, an unreturned process constructor
after entry, or an uncertain caller close leaves the original fence in place;
a later process-only sidecar cannot clear it. Uncertain guardian launch-pipe
rollback suppresses its process proof and positive acknowledgement.
If a cleanup sweep reaches its deadline, the guardian retains custody and
retries while the caller's bounded wait can fail. The guardian retains the first reaped worker result
across retries and never signals that remembered PID after reaping it.
An unreadable child inventory does not skip nonblocking reaping; only `ECHILD`
proves that no owned children remain. A live hidden child keeps cleanup pending.
An outer guardian contains a failed nested owner.
On Windows, a shared native process owner retains each descendant's creation
handle and waits for kernel exit before acknowledging cleanup. Nested steps
wait for their own complete subtree, with kill-on-close Job Objects as fallback
containment. Ctrl+Break uses the same deferred cleanup path as Ctrl+C.
Windows emergency cleanup remembers an accepted stop for the exact pending
creation event and retries continuation directly after a continuation error.
A continued event-only exit can complete a drained sweep; an unobserved event
queue cannot. The original error remains and no cleanup callback is issued.
The standalone native emergency-root marker measures process-handle cleanup;
separate callback-refusal controls cover receipt behavior. It contains no
unmeasured `receipt_issued` assertion.

Linux preflight checks the procfs namespace hierarchy, actual subreaper activation and
non-dumpable child visibility before moving output. Native spawn returns a
parent-owned pidfd for the original probe before the separate child-handle
handoff. After native spawn returns, readiness and cleanup have deadlines,
including when the probe stops or exits before handoff. The retained birth
pidfd binds escalation and exit proof without reopening a numeric PID. The
native process-creation call itself is not a bounded operation.
Raw `pidfd_spawn` errors do not prove empty cleanup: libc does not separately
report its internal wait and close outcomes. Uncertain creation stays fenced.
The probe passes only `LD_LIBRARY_PATH` when it is set, allowing the selected
shared Python interpreter to load its libraries. Credentials, `PYTHON*` settings
and loader injection settings are excluded; Python still runs with `-I -S`.
Guardian and signal-reset Python processes also start in the caller directory
with that minimal interpreter environment. The requested worker directory and
environment are transferred separately through an inherited anonymous
descriptor. The local helper and fixture matrix anchor caller-relative loader
directories before changing directory. Relative or empty entries are refused
when the caller directory contains `:`, `;` or `$`, because anchoring would change
loader-directory or token interpretation; absolute and leading origin-token
entries remain unchanged. An entirely empty `LD_LIBRARY_PATH` remains empty;
only empty entries inside a nonempty list denote the caller directory.
CLI status output is best effort. After work and cleanup finish, a failed final
status-stream flush cannot replace the build exit status with an interpreter
shutdown error; active workers retain their original output descriptors.
After a proved matrix output-delivery failure, further diagnostics are retained
in `.local-validation/mixin-matrix/diagnostics-<id>.json` instead of writing again
to possibly full output pipes. Diagnostic storage failure still fails the command.
Typed output-delivery errors also mark those pipes before fatal cancellation,
timeout or cleanup diagnostics, including chained or attached delivery errors.
For private validation workspaces, the helper copies regular, non-link matrix
diagnostics with their byte hashes into
`.local-validation/recovery/<attempt>/mixin-matrix/` before deleting the
workspace. A failed directory scan or retention copy keeps the source workspace.
Before starting another build, run
`python3 scripts/local_build.py --retain-matrix-diagnostics` (use `python` on
Windows) if the latest exact attempt reports
`matrix_diagnostics_retention_pending: true`. Inspect both
`.local-validation/latest-attempt.json` and the matching
`.local-validation/recovery/<attempt>/attempt.json`: a recovery-first update
can retain the pending flag while the public record still lacks it.
Preserve the checkout until that
retry succeeds or independent recovery is complete. A new build reconciles this
pending retention before it can supersede the attempt. Cleanup proof that arrives late
can unlock the same retry; process disappearance alone cannot.
Retention writes a synced temporary copy, verifies it and publishes without
replacement. Partial copies keep non-upload names. Recovery-first journal updates
bind the exact predecessor public record, so interruption between either write
can resume without adopting an unrelated attempt. Older arbitrary divergent
records without that witness still refuse.
After exact owner and cleanup proof, a completely read regular diagnostic with
an invalid producer record can settle as quarantined recovery evidence. Its
original source remains in the private workspace, and an exact hashed copy is
kept under `recovery/<attempt>/mixin-matrix-quarantine/`. The
`quarantined_matrix_diagnostics` inventory pins both units and cannot be dropped
or changed by reconciliation. These bytes are excluded from the checked export
inventory; valid diagnostics can settle and later builds can proceed without
deleting the incomplete source. Directory-scan or file-read failures remain
retryable pending state and cannot be reclassified as malformed content.
CI repeats isolated verification against the workflow-owned source manifest
before inspecting retry records or executing a checkout helper. Both `checked-v1`
and `checked-v2` helpers receive neither the external export parent nor
`GITHUB_OUTPUT`; they can complete retention but do not select upload paths.
After either a successful or failed retention call, the workflow-owned reader
independently verifies the exact terminal owner pair, source inventory, applicable
cleanup or committed-bundle proof, and complete diagnostic bytes before emitting
exact filenames. A retained inventory can therefore survive a public-journal
write timeout without turning that failed retry into success.
A pending workspace-only fallback requires an authenticated committed validation
bundle, or a terminal build-only candidate with its exact successful final build
receipt. A failed matrix validation can instead supply its exact recorded final
matrix admission and matching terminal worker cleanup receipt. An earlier build
receipt cannot clear a later failed or interrupted validation.
Unsupported old records lacking that evidence remain refused. The reader also
accepts supported terminal retained inventories without a capability field,
without invoking an unknown older helper. A legacy retained inventory without
a cleanup receipt or committed bundle proves its recorded diagnostic bytes;
its export does not establish process cleanup or permit another worker.
The reader rechecks directory membership and
bytes after export, so a later directory addition cannot become an upload member.
Unknown capabilities, unresolved inner matrix records and pending moves remain
refused. Both retained and workspace-only exports include
`matrix-diagnostics-reference.json`, listing each selected diagnostic's filename,
byte count and SHA-256 together with the attempt and verified source identities.
The workflow-owned `legacy_retained_diagnostics.byte_reference` log record pins
that reference file's name, byte count and SHA-256. After downloading, first
match the reference bytes to that log record, then match the exact diagnostic
member set and each member's size and digest to the reference. Selected bytes
remain mutable after export; a missing or mismatched reference is not verified
diagnostic evidence. This workflow-owned selection does not establish protection from
malicious code running as the same account. Auxiliary diagnostic outcomes do not
revoke an already verified JAR.
The checked retained-diagnostics artifact uses only these exact checked paths.
The general diagnostic artifact separately includes standalone
`.local-validation/mixin-matrix/diagnostics-*.json` files through its diagnostic
glob; that upload is not a checked retention result. Both general diagnostic
uploads exclude `.jar` filenames with any ASCII letter case. If repository copy I/O fails, a separate export may use
the exact cleaned workspace while preserving the original retry failure and
pending record. These diagnostics are not validated artifact inputs.
An unresolved inner matrix active record, observation refusal marker or observation
staging file pins its complete private workspace and recovery metadata. The outer
step receipt cannot clear that independent inner recovery fence.
Journaled local steps and standalone matrix runtimes publish cleanup receipts.
Each matrix CLI holds its independent nonblocking
`.local-validation/mixin-matrix/matrix.lock` for the complete command. Once per
command, before its first intent or native preflight, it exercises the real
receipt publication and read protocol. Linux
requires atomic `renameat2` with `RENAME_NOREPLACE` on that filesystem; Windows
uses no-replace rename. A committed receipt has one name and remains usable
after publisher death. Before each runtime and its process-creating preflight,
the command defers cancellation and atomically publishes a complete, flushed
and fsynced `active.json` intent without replacement, naming a unique
`cleanup-<attempt>.json` receipt. Only that
exact, strictly validated cleanup proof permits the next runtime or invocation.
The same complete-file publication protocol persists its expected attempt,
every independently known worker PID and return code in schema-2 `observed.json`,
including observations made before cancellation, output failure or a lost
guardian acknowledgement. Historical schema-1 observations cannot identify the
observed worker PID. Even a complete result matching a worker cleanup receipt
stays fenced and requires independent recovery; it is not automatically
reconciled as a schema-2 observation.
Interrupted temporary files are not authoritative attempts or observations;
committed mismatches stay refused after caller memory is lost. Numeric fixture exits, including
127, can still be aggregated. A signal-terminated Linux command remains an
unconfirmed-startup failure because trampoline readiness and pipe EOF cannot
prove that exec completed. Missing or malformed
proof stops the matrix and blocks the next command. Completed receipts are
retained. Caller death after receipt and required observation publication can be reconciled, while missing
proof, guardian loss without completed proof and unknown creation remain refusals.
A lost guardian acknowledgement still fails that invocation; exact completed
proof and required observations can permit reconciliation on the next invocation. This covers process
crashes, not power-loss durability or hostile same-account state modification.
A complete intent committed before native admission still requires exact cleanup
proof after abrupt caller loss; the protocol cannot infer that no worker started.
New schema-2 intents record an observation phase. The helper durably changes it
from `unentered` to `required` before invoking a backend that can expose a worker
result. Once required, even failure to create both observation and refusal files
keeps the next invocation fenced. Receipt-only recovery requires a durable
`unentered` phase and an exact no-worker receipt. Ambiguous legacy receipt-only
records remain refused; valid complete historical observations remain usable.
Cancellation recorded during failed-result reconciliation, marker removal or
handler restoration aborts before the next JVM. Only proved numeric fixture
failures can aggregate when no cancellation is pending.
Incomplete Windows output delivery still fails the step. An authenticated
subtree result can retain its cleanup receipt only after the local connection,
exchange thread and relay resources finish cleanup; a live thread or failed
native close still withholds the receipt.
Positive Windows replies check retained failure while initiating their actual
message-mode pipe write under the same gate. The reply owns a duplicated handle,
buffer and original overlapped operation; completion and cancellation drain
outside that gate, so a blocked peer does not delay failure retention. A write
already initiated can complete later; no new positive write starts after a
retained failure, including an emergency failure published through the same gate.
A definite synchronous native pipe disconnect is a failed delivery, and does not
block unrelated scopes after its non-pending operation and private handle are
closed. Unknown startup outcomes remain cleanup failures. Combined cleanup errors
also retain secondary relay delivery evidence so diagnostics avoid a known full
pipe. Cancellation is a request, and the original operation must
reach a terminal state before its resources close. Native initiation and opaque
extension error cleanup do not have a promised time bound.
Windows relay pipes use native cancellable writes; ordinary file destinations
retain the CRT's append or current-offset semantics. Only private relay
duplicates use binary mode, preserving worker CRLF and LF bytes without changing
the caller's text mode. Relay ownership records are allocated before acquisition;
rollback closes known descriptors even when thread start is ambiguous, and a
late thread cannot claim already-closed resources. Unknown partial pipe creation
still withholds cleanup proof. Native transport cleanup failures remain sticky
across concurrent ordinary errors; a failed thread join does not skip cleanup
of other known resources or count as proof that the thread exited.
The listener target retains ownership of its spare endpoint until acceptance
stops, including a late target after an ambiguous start or refused join. A
refused exchange or relay join still permits cleanup of independent known
resources, while the uncertain thread keeps cleanup unproved.
Windows pipe acquisition owns its native open attempts within the connection
deadline. Positive no-request refusal or completely closed pre-request
resources can establish an empty receipt; unknown native acquisition, handle
transfer or close outcomes cannot. Cancellation before request admission sends
no worker request, while cancellation after admission requires the actual
subtree result.
Helper loss after an owner proves cleanup but before the helper persists its
receipt, or loss of the nested terminal acknowledgement, still has no durable
replay protocol. Unsettled relay I/O after its deadline also withholds proof.
Those cases require reconciliation and are not made successful by a timeout.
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
Standalone admission does not verify that a separately protected outer owner
exists. Refusing managed reuse and avoiding reused numeric PIDs do not stop work
that survives destruction of the outermost guardian; a surviving external owner
or independent operator reconciliation is required.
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
Completed daemon-control history follows the same auxiliary-metadata rule:
ordinary work can retain unavailable non-link metadata after verified cleanup,
and a new stop can preserve an unwritable old auxiliary record before reusing
its journal. That path first copies the exact proved terminal journal without
replacement to `daemon-control/retained-preview-journals/<attempt-id>.json`.
The original `preview-recovery/<attempt-id>/` directory and its receipts remain
protected with that copy. Archived units plus the new owner must fit the
existing three-attempt bound, and their combined bytes must fit the history
budget. Unproved cleanup, conflicting or unavailable preservation, and exhausted
protected-history budgets still refuse before another stop worker is admitted.
Ordinary previews still require their own history repair; this narrow stop
handoff does not provide general history retirement.

Managed history targets three recovery attempts in total and three validated
bundles in total, counting protected entries toward each target. With two
protected recovery attempts, at most one unprotected attempt remains after
count-based pruning, even when usage is below the disk budget. Protected
private-move records, their workspaces and required bundles can exceed the
targets; the active attempt and last successful bundle also remain protected. A workspace
and its recovery metadata are one retention unit. A 2 GiB total history budget
can prune older unprotected entries. A verified journal reference is the
authoritative success pin; a stale auxiliary pointer does not additionally pin
an older bundle. If protected data exceeds the budget, preserve the complete old
state and use a fresh checkout. Moving a referenced bundle or clearing its
pointer is not a supported way to make the old checkout reusable. Archive the
complete evidence when it must be kept longer.
Preview bookkeeping has a separate three-attempt bound and does not prune build
recovery. Old history is renamed out of the managed namespace before recursive
deletion. Abandoned initialization, bundle and retired-history staging are reclaimed under the
checkout lock only after the previous owners have been reconciled.

CI loads its verifier from the exact workflow revision using an absolute Git
executable installed outside the checkout. Before and after build execution it
checks source bytes and executable flags, including the original inventory's
flags when comparing the receipt. The same final verifier selects and exports
the receipt-bound JAR into its external tooling directory; candidate code does
not reselect the latest bundle afterward. A stale `running` journal can select
only its own committed bundle with the `active_step` key absent. The fixed
`selected-artifact.jar` filename also keeps literal glob characters out of the
upload path. The exported digest and size bind subsequent downloaded-byte
verification. A same-account process can still alter staging after export;
successful CI alone is not independent upload or release authorization.
Local verifier use can select an absolute external executable with
`LOCAL_VALIDATION_GIT`; GitHub Actions rejects that override and keeps its fixed
runner Git path. After closing the staging writer, export acquires native write
exclusion for staged hashing, provisional non-replacing link creation and the
final hash of that name. Linux requires a read lease and checks that it remains
intact; Windows retains a read-sharing handle that excludes writers and deletion.
Existing writable mappings, an unavailable capability or a lost lease refuse the
export. Metadata checks supplement that exclusion; timestamps alone are not a
content-stability guarantee. A Linux lease can be forcibly broken between a
check and link creation. The final name is provisional: only the returned
verified path/digest reference authorizes upload, and a lost guard emits no such
reference even when a destination was created. The guard ends when export returns, so downloaded
bytes still must match the logged digest and size. Pathname cleanup cannot atomically
identify the owned object at deletion, so exports leave staging and published
names untouched and report namespace reclamation as unconfirmed. A failed export
retains its unverified destination, if publication was entered, and emits no
upload path. A successful export reports its extra retained staging name for
separate owner cleanup; this does not revoke the verified published bytes. Receipt
JAR spelling must exactly match the physical file, including on case-insensitive
hosts.
Mandatory local validation tests exercise native artifact guards on the default
`tempfile` volume. Before Gradle starts, `--validate` runs a supervised probe in
the private unittest workspace with the same child environment. It probes that volume's
write-exclusion support. Linux requires enabled read leases on this filesystem;
an unsupported temporary volume is an explicit preflight refusal. Set a suitable
absolute `TMPDIR` on a supported volume before invocation when the system
default lacks that capability. A relative path can resolve differently in the
private validation checkout. Positive export fixtures use a glob-safe temporary
allocator shared with a separate preflight; it can select a writable working-
directory ancestor when configured-temp ancestors are unsuitable. Because the
probe and unittest share their working directory and environment, the fallback
uses the same selection context. Both selected
filesystems must pass native write-exclusion checks before Gradle. CI keeps its
native controls mandatory, including Windows mapped-view admission.
Positive reports must contain
non-whitespace bytes in the same stream observation that matches their digest.
Standalone export does not require `GITHUB_OUTPUT`; Actions output does.
The dependency verifier also exports the exact parsed snapshot bytes to an
external checked copy, with a separate logged SHA-256 and byte length. Current
consumer acceptance requires the downloaded JSON to match that export record.
Export destinations with glob metacharacters or literal escape characters in
their components are refused before output creation, so ancestor names cannot
redirect the uploader or alter its member name. Windows path separators remain
supported.
The producing account can still modify inputs, verifier tools, baselines, logs
or exported files; these observations do not attest an independent sandbox or
the exact inputs Gradle read.
PR-head JAR uploads use `head-mod-<OS>-<attempt>`; their names do not imply a
tested merge checkout. Separate merge jobs reuse only this run's successful head
builds for an equal tree. A differing merge tree must pass complete local validation and its source
gate before its separately named JAR upload. Failure diagnostics contain reports,
test results and receipts, excluding JARs; merge artifact names include the
actual run attempt so a retry retains earlier diagnostics.
When the verified merge tree differs from the head tree, merge validation first
restores the fixture cache keyed by that merged checkout's pinned artifact
definitions. Cached bytes still pass their normal digest checks, and the merge
tree must earn its own validation receipt and JAR. Cache restoration never
substitutes the head receipt or changes the tree-equivalence decision.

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
