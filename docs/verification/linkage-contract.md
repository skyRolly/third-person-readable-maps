# Packaged-JAR linkage verification contract

The full fixture suite requires a JDK that can compile for Java 8 and 21 and
run Java 21 class files; the project uses JDK 25. The BOM runtime controls also
require the runtime to honor `-Dfile.encoding=windows-1252`; CI pins Temurin
25.0.5+8 and an incompatible runtime fails the explicit charset precondition.
Set `JAVA_HOME` to that JDK,
or put its `java` and `javac` on `PATH` when `JAVA_HOME` is unset. This build
requirement is separate from the Java version required to play the mod.

Run `python3 scripts/local_build.py --validate` (use `python` on Windows)
for a serialized clean build and all required local validation gates against a
private, read-only source capture. Linux and Windows are the supported build
hosts. Linux builds require Python 3.9 or newer and GNU libc with
working `pidfd_spawn` support (glibc 2.39 with the upstream BZ 31695 exec-failure
fix, or a later release). Linux requires child-subreaper containment, the same PID namespace in
procfs, non-reaping waits, and retained-pidfd signaling and waiting. The probe
uses `os.pidfd_open`, `os.P_PIDFD` and `signal.pidfd_send_signal` with kernel
support (Linux 5.4 or newer), and a native syscall policy that permits atomic
process creation with a pidfd. Unix socket `sendmsg`/`recvmsg`, `SCM_RIGHTS` and
`MSG_CMSG_CLOEXEC` transfer the probe's self-opened handle to the parent.
Missing capabilities are refused before build journals or output changes.
The initial Linux probe first records a separate cleanup intent under the
checkout lock; unconfirmed cleanup retains that intent and blocks another probe
until independent reconciliation. The macOS library model below does not certify a macOS build
host. Raw `build/libs` files are candidates. A committed validated bundle and its
receipt identify the captured source bytes and exact validated JAR/reports.
Individual fixture/API commands are diagnostic checks and do not publish that
receipt. The local validation protocol is specified below.

For build-only work, run `python3 scripts/local_build.py` (Windows:
`Build-Windows.bat`). The explicit `--candidate` option selects the same private
mode and must be placed first. Each attempt
captures a new private source workspace and runs only supervised Wrapper
preflight and `clean build`. It checks source identity and reports candidate JARs
under that workspace's `build/libs/`; it does not run the complete validation
suite, publish a validated bundle or replace public raw output. Candidate work
and recovery records remain protected and count against the managed disk budget.
An interrupted private candidate requires its original process-cleanup proof
before another build can start. A proved retry uses a new private workspace;
it preserves the interrupted workspace, its receipt and independent public
output. Unconfirmed process cleanup continues to block retry.

The verifier reads the packaged class files and checks each declared
Minecraft version against its integrity-checked client, mappings and declared
game libraries. Candidate, mapped game and selected game-library classes share
one resolver; external library names are never Minecraft-remapped. The verifier
checks each distinct Linux, Windows and macOS library classpath selected by the
supported metadata OS-name rules. Unknown rule conditions, ambiguous libraries
within one platform and duplicate library classes fail closed.
The Python packaged-API verifier decodes JSON as UTF-8 and rejects duplicate
object keys. The Gradle verification task uses Groovy's JSON parser and is a
separate check; the pinned Gradle parser accepts the last duplicate key and
rejects a leading UTF-8 BOM. The strict Python verifier is required as well.
The Python verifier accepts a BOM in Fabric metadata, matching the pinned
loader, but the Gradle check still rejects it. The Python verifier rejects a
BOM in Mixin configuration because the pinned Mixin reader uses the platform
charset and a BOM is not portable on supported older Java runtimes.
Both packaged JSON resources must contain objects. An explicitly declared Mixin
`minVersion` must contain one to four ASCII numeric components, each one to five
digits and no greater than 32767, before the padded version is compared with
0.8.7, the version supplied by the pinned Fabric Loader 0.20.1. Nonempty or
malformed `requiredFeatures` declarations are unsupported. A declared
`parent` key is unsupported: inherited configuration resources, settings and
initialization behavior are not modeled. A missing-parent negative fixture and
a no-parent positive fixture execute the pinned Mixin runtime. A declared
`compatibilityLevel` must be a pinned Mixin level (`JAVA_6` through `JAVA_25`)
no newer than the branch's advertised Java baseline. The Gradle packaged gate
requires the JSON Boolean `true` for `required`; a truthy string is not enough.
Where a JOML coordinate is pinned, the pin is enforced for each supported
platform and every selected archive is integrity-checked; mutually exclusive
entries for the same pinned coordinate are evaluated on their own classpaths.
The preliminary constant-pool member check uses that same selected composite
classpath, so a reference whose game-owned symbolic owner inherits a member
from a runtime library is resolved on every applicable platform. Consumed
instructions still receive the separate access, kind and staticness checks.

The checked subset includes consumed field and method instructions, constructor
calls, class/interface invocation kind, staticness, applicable access, field
initialization context and consumed method handles. Writes to final fields are
accepted only in the declaring effective class's appropriate initializer;
final-field setter handles and unproven write contexts are rejected. A Mixin
member without a target collision is checked in its effective target context;
collisions and references from another class to a Mixin are unsupported.
Mixin declarations matching a final method on a verified target superclass or
the known final methods of `java/lang/Object` are rejected. The verifier does
not load other platform superclass metadata, so a Mixin with non-private
instance declarations is rejected when that target ancestry is unresolved.
Candidate subclasses and other Mixins also check final methods contributed to
their target ancestors using the transformed target view.
An inheritable final method contributed to a non-final Mixin target is rejected:
the verifier does not enumerate every potentially loaded game subclass.
All transformed targets are visible during hierarchy and member resolution.
Candidate and game-archive descendants are checked for inherited interface dispatch
conflicts even when they contain no call to the affected method. Interface checks
cover actual added interfaces or effective merged instance methods matching known
interface obligations; unchanged defaults and repeated existing interfaces are
not new obligations. New instance declarations must not remove previously concrete
interface dispatch on a transformed abstract target or affected abstract descendant. Method-only changes
with opaque interface metadata require a proven public concrete class selection
unless the signature is already checked by full dispatch; unknown metadata is not
evidence of no matching method. Archive discovery caches only the immutable mapped
class header index for the open read-only archive; external ancestry is resolved
per selected classpath. Equivalent library classpaths share linkage passes only
after each consumed archive's selected mirror URLs have been integrity-checked. Private and static
class declarations do not implement interface methods; selected non-public methods
are rejected. The contribution-specific interface closure rejects opaque platform
parents and requires concrete implementations even on abstract targets, since not
all potentially loaded descendants can be proven. Both contribution-specific
interface dispatch and original class-owned symbolic baseline resolution use
bounded metadata for stable public and protected Object instance declarations
(including clone and finalize) and known empty marker interfaces, preferring
actual supplied metadata. Interface selection filters private/static class
declarations and requires a public selected implementation; symbolic baseline
lookup does not filter them and fails closed when searched platform ancestry
is opaque. Neither view changes the ordinary symbolic resolver.

For pre-existing game receivers (targets and scanned archive descendants),
every effective contributed private method that becomes the class-owned
selection is checked against the original symbolic binding, even without an
interface obligation. A different declaring class is conservatively
rejected, including private-to-private changes without nest attributes:
the original declaring class itself may have legal subclass-owned references.
A genuinely absent original selection is allowed only when the searched
metadata proves absence. Stable static contributions are tracked separately
from interface implementations. Class-owned selections must retain staticness;
effective non-private class contributions must preserve inherited public,
protected and package-private class-method access for existing callers. A
protected replacement can remain protected only when every superclass between
the new and original declaring owners shares the same proven runtime package;
otherwise it must be public. Cross-package replacements of package-private
methods must be public. A contribution must not change the original declaring
owner of a private binding, including when the new declaration is public.
A new abstract declaration
must not replace a known concrete class-owned
selection. Ordinary non-private, non-synthetic static Mixin methods and fields are rejected
because the pinned Mixin applicator rejects them. This is a conservative binding proof, not a scan
of all existing game instructions or handles. An abstract target that loses a
concrete class-owned selection remains rejected even when an inspected child
overrides it, because other callers or descendants are not fully scanned.
Candidate-owned receivers also receive staticness and abstract-selection checks
and actual candidate instruction/handle checks, including rejection of a changed binding to a contributed private
helper even when the merged caller could access it. Intentional references
to a newly contributed local Mixin method follow the separate local-reference
rules. This proof is limited to modeled method contributions and hierarchy; it
is not a proof of arbitrary transformations or static initializers,
unscanned library descendants, or all actual Mixin renaming behavior.
Mixin injection annotations are limited to one HEAD or TAIL target, the modeled
`cancellable` option, and the required configuration; unsupported options
fail closed. Injection handlers and targets in this subset are void; TAIL must
have a void return instruction. Non-void callback handlers are unsupported.
Injection handlers and non-public synthetic Mixin methods are renamed by the
modeled Mixin transformer, so their original names are not treated as target
members. A public synthetic method can retain its name when the target has no
matching declaration; its signature is included in transformed dispatch checks.
Direct Mixin references to any synthetic method or injector fail closed until
their rewriting is modeled. Injector annotations must be runtime-visible, as
required by Mixin. A visible injector's source name does not count as a target
collision or inherited override; synthetic methods remain subject to those
conservative checks.
An effective Mixin contribution whose parsed field or method descriptor names
a registered Mixin type is rejected, including array component, argument and
return types. Mixin can rewrite those types to targets, changing collisions and
interface obligations; this restriction also applies to ordinary methods.
Supported bridges use the checked javac covariant form with unchanged arguments,
compact local loads, one same-name virtual call and no exception handlers.
The destination's return type must be provably assignable to the bridge return
type. The bridge's destination first resolves on its transformed symbolic owner
to a public class method; virtual selection then checks each affected receiver.
Private and static descendant helpers cannot override that method. Selected
abstract or native delegates remain unsupported. Other bridge forms fail closed. A newly contributed abstract
method must not be selected on a concrete transformed target or inspected descendant,
even when no original symbolic binding existed or a descendant declares a private
or static helper with the same signature.

Contributed fields must not hide an original inherited field with the same name
and descriptor. Such a change can alter access, staticness or the storage read
by unchanged game code. A fresh field is accepted only when the known hierarchy
proves that no binding is replaced; opaque platform ancestry remains fail-closed.

The Fabric Knot fixture in `tests/fabric_mixin_emission.py` uses
hash-pinned Loader 0.20.1 and its Mixin 0.8.7 implementation to compare emitted
target classes with the verifier for private, synthetic, static, abstract and
javac-generated bridge cases. It also exercises class-owned calls, method handles
and interface calls. Ordinary unittest discovery runs offline fixture-integrity
tests; it does not run this separately required Knot suite. Provision the seven
pinned JARs explicitly with `python3 scripts/provision_mixin_fixtures.py` on
Linux, or `python scripts/provision_mixin_fixtures.py` on Windows. The
default persistent cache is under the user's cache directory; set
`MIXIN_RUNTIME_ARTIFACT_DIR` or pass `--directory` to choose another location.
Existing files and Gradle-cache fallbacks are checked by size and SHA-256 before
use; execution copies verified bytes to a private temporary directory. An
explicit directory must be complete, and missing or corrupt files fail closed.
Provisioning uses at most three attempts for transient network failures, with
a total 30-second deadline per attempt enforced by a disposable, reaped reader
process. `--repair` explicitly allows replacement of a corrupt persistent cache
entry only after new bytes pass the same size and SHA-256 pins. The old entry
remains intact if acquisition, verification or atomic publication fails. CI uses
this repair mode to recover from a rejected restored cache. Ordinary fixture
execution remains offline and rejects corrupt bytes. Explicit provisioning can
also recover when every Gradle-cache fallback is corrupt or unreadable.

For an offline run after provisioning, point `MIXIN_RUNTIME_ARTIFACT_DIR` at
the provisioned directory and run `python3 tests/fabric_mixin_emission.py -v`
on Linux, or `python tests/fabric_mixin_emission.py -v` on Windows.
`JAVA_HOME` selects a compiler supporting `--release 8` (the full build and
ordinary suite require Java 25); `MIXIN_RUNTIME_JAVA_HOME` selects a separate
runtime, and `MIXIN_RUNTIME_EXPECTED_MAJOR` requires its observed major version.
CI explicitly provisions the cache and runs `scripts/run_mixin_fixture_matrix.py`
on Linux and Windows. The matrix uses Java 8/11 for branches declaring Java 8,
16/17 for the 1.17-1.19.2 branch, 17 for Java 17 branches, 21 for Java 21
branches, and Java 25 for every branch. Missing runtimes fail the required step.
Fixture JVM and compiler processes exclude ambient Java option variables. The
matrix resolves relative cache/compiler paths and PATH entries before changing
directories, including empty entries that mean the caller directory. A dedicated
compiler pin prevents a path separator in a directory name from reinterpreting
the compiler's location as multiple search entries.
The local helper also resolves relative Java homes, runtime homes and PATH
entries against the original checkout before entering its private workspace.
On Windows a kill-on-close Job Object owns the fixture tree before it can spawn
Java. Cleanup waits until the job has no active workers. Linux uses independent
child-subreaper guardians for nested runtimes, as described in the containment
section below. A private lifetime pipe requests descendant cleanup when the
owner exits. Signals are recorded without asynchronously raising during launch
or cleanup. Cancellation, timeout and normal completion stop and reap owned
descendants before acknowledging cleanup.
The local helper refuses to reuse an interrupted attempt whose cleanup record
is absent or incomplete. Uncatchable termination of the guardian itself remains
an outer-supervisor responsibility.
These fixtures do not establish general Mixin, game-client or graphical acceptance.
Consumed method-type, method-handle and dynamic descriptors receive
class-access checks. Ordinary method descriptors do not by themselves imply
that the caller must access each named type.

The verifier deliberately rejects non-constructor `invokespecial` uses outside
the bounded same-class private case and cross-package protected instance instructions whose receiver would require
dataflow proof. A protected method handle is accepted only when its symbolic
receiver is constrained to the caller or a subtype. Dynamic constants and
unrecognized dynamic bootstraps are rejected; the supported invokedynamic form
is the standard three-argument `LambdaMetafactory.metafactory` bootstrap.
These restrictions can reject valid programs and must be revisited before
introducing an unsupported pattern. The fixtures include positive and negative
cases and exercise the actual namespace-adapter entry point.

Private access between Java 11+ nestmates requires parsed `NestHost` and
`NestMembers` attributes, reciprocal host membership, the same runtime package,
and the same verified candidate, game, or library-archive origin. The model
deliberately rejects cross-archive nests because a common runtime class loader
is not established. Mixin references use the transformed target as caller;
the original Mixin's nest privileges are not transferred. Same-class private
non-constructor `invokespecial` is supported for Java 8 compiler accessors;
other non-constructor special selection remains unsupported. Final-field writes
still require the declaring class and initializer, even for nestmates.

Ordinary descriptors require referenced game and dependency classes to exist;
they do not by themselves make a package-private type inaccessible to a caller.
Actual class instructions, class constants, consumed method-type and
method-handle descriptor classes are checked for accessibility, including
candidate-owned classes. A Mixin's direct self `checkcast` is checked against
its transformed target; other class uses referring to a Mixin are outside the
supported transformation subset and fail closed.

Direct candidate superclasses and superinterfaces are checked independently of
ordinary descriptors: the class must exist, be the correct class/interface
kind, be accessible, and not be final when extended. Duplicate interfaces,
cycles, missing hierarchy edges and sealed supertypes are rejected. The model
also rejects sealed candidate declarations rather than claiming to prove their
module and permitted-subclass rules. `java/lang/Object` is the supported direct
platform superclass for candidate classes; other direct candidate platform
supertypes are rejected. Platform hierarchy edges within the game or libraries
are left to the configured Java runtime. For non-public access the bounded
runtime-package model requires matching package names and verified candidate,
game, or single-library-archive origin; cross-archive same-package access is
rejected when common class-loader identity is not established.

Mixins are not treated as ordinary runtime subclasses. Their declared
superclass must occur in the target's superclass ancestry (following only class
superclass links), and interfaces they contribute are checked as accesses from
the transformed target. Inherited Mixin member references use an immutable
view of the target with its validated contributed interfaces and non-constructor
members, including when the
symbolic owner is the target itself. Contributed instance signatures are checked even when no candidate instruction
calls them: contributed interface obligations on concrete transformed receivers
require a public concrete implementation. Ordinary helpers retain their separate
symbolic-access and concrete-selection checks.
Interface dispatch ignores private and static declarations for selection, while
selected non-public instance methods fail. A private instance declaration in an
ancestor of a subclass inheriting a default is conservatively rejected where
HotSpot 21 and 25 exhibited AbstractMethodError; the directly implementing class
is checked separately. Ambiguous defaults fail. Ordinary symbolic resolution
retains its original access checks; the private-contribution binding check
described above is independent of interface obligations. Method-handle constant-pool constraints are
checked before owner-dependent linkage, including platform constructors; constructor
handles must have a void-returning method descriptor even when unused. All handle
kinds validate their owner constant and field/method descriptor grammar; instance
handles include the receiver in the 255-slot limit. Full candidate reads reject
empty or oversized Code bodies, and duplicate BootstrapMethods attributes fail
even when an individual table is empty.
Multiple Mixins contributing to the same target are unsupported
for this resolution. References to
another Mixin, unsupported platform superinterfaces and unproven transformations
fail closed. A Java 8 private helper invoked on the same Mixin is resolved with
the effective target as both owner and caller; a different Mixin, a collision,
or a non-private or otherwise unsupported special invocation is still rejected.
The default `java/lang/Object` superclass is accepted after the target and all
reachable non-platform hierarchy edges have been validated, even when the
target ancestry crosses a platform superclass. Other explicit superclass
relationships must be established by the bounded lookup; unresolvable platform
ancestry is not assumed. Platform class validity remains the runtime JVM's
responsibility. Enum and record fixtures exercise only this static hierarchy
model, not a claim that every transformation of those targets is supported.
When a higher-priority unresolved platform interface or non-Object superclass
could declare a field, field lookup fails closed instead of selecting a later
ancestor; a field declared on the symbolic owner remains resolvable.
The non-platform hierarchy of each consumed game or selected-library member
owner is validated even when that owner declares the referenced member itself.
An inherited package-private final method can conflict only when package names
match; same-name packages with unproven loader identity remain conservative.
The bounded resolver does not load platform class metadata. A member reference
whose symbolic owner is a game, library or candidate class, but whose only
declaration lies in an unresolved platform superclass or interface, therefore
fails closed as a missing member or game reference even when the JVM could resolve it. Direct
platform-owned references remain delegated to the configured Java runtime.

| Reference | Verification within this contract | Boundary |
|---|---|---|
| Ordinary descriptor | Required game/library class exists | Descriptor alone is not an access to its type. |
| Class instruction, constant, method type/handle descriptor | Existence and applicable class access | Platform APIs rely on the Java target and JVM. |
| Candidate superclass or superinterface | Existence, kind, access, finality, ancestry/cycle and supported sealing | Non-Object candidate platform supertypes and sealed hierarchies are rejected. |
| Mixin superclass and contributed interface | Target ancestry and effective-target access | Arbitrary Mixin hierarchy and interface targets are unsupported. |
| Field, method, constructor or handle | Resolution, owner/member access, staticness and invocation kind | Unproven special selection and protected receiver dataflow fail closed. |
| Final field write | Effective declaring class and initializer context | Setter handles and unproven contexts fail closed. |
| Private nestmate access | Reciprocal metadata, package and verified origin | Cross-archive nest identity is not assumed. |
| Supported dynamic bootstrap | Known LambdaMetafactory form and consumed references | Other dynamic bootstraps and runtime-generated linkage are rejected or unproven. |
| Exception handler | Instruction boundaries are checked; catch-all accepted; declared catch type must have provable Throwable ancestry | Unlisted platform exception hierarchies fail closed. |

This is not a complete JVM bytecode verifier or a proof of every transformed
Mixin behavior. Platform APIs rely on the configured Java `--release` target
and the runtime JVM; Fabric/Mixin callback internals rely on the declared
loader. The checker does not prove arbitrary operand-stack dataflow, all lambda
adaptation behavior, reflective calls, native code, or runtime-generated code.
The 1.0.0 artifacts still need their separately recorded runtime, graphical,
security and independent review gates. A passing static check is not visual or
release acceptance.

The packaged verifier requires a client-active Fabric mod and the client-active
Mixin registration it checks, and rejects additional unmodeled Mixin configurations. It checks every
candidate class against the branch's Java bytecode ceiling, rejects preview
versions, and validates `ldc`, `ldc_w`, `ldc2_w` and `invokedynamic` constant
pool tags and dynamic constant widths. The Gradle JAR gate independently checks
class versions. These checks do not replace the JVM bytecode verifier.


## Additional format and transformed lookup checks

Adding an interface also adds inherited field-resolution candidates. For every
field declared by an added interface or its parents, the transformed target must
preserve the original field owner when a binding already existed. Own target
fields and earlier interfaces retain their existing precedence. A new interface
field that redirects an inherited instance-field access is rejected even when
the Mixin declares no field itself. The pinned Knot fixtures inspect the emitted
interface list and unchanged caller instructions and include fresh-field and
empty-interface positive controls. When added interfaces determine a new field
binding, every possible first interface must select the same declaring field.
Mixin's interface set need not preserve declaration order. Ambiguous new owners
are rejected; a unique fresh field, a shared ancestor field, an own target field,
and an unchanged earlier-interface binding remain supported. A consumed
`getstatic Target.value:I` fixture compares the predicted owner with the emitted
interface order and actual value, including a mutation that restores the former
acceptance when this gate is disabled.

Class-method selection is relative to the resolved declaration. A matching
private or static descendant helper does not override an instance method.
Package-private contributions require a proven runtime package match, or an
eligible transitive override through an intermediate declaration. The selector
retains all eligible declarations so a nearer package-private declaration does
not hide an earlier public override. Target and archive-descendant checks remain
separate; the regression fixture bypasses only target validation to prove the
archive check cannot be masked by an earlier rejection.

Mixin injector options use the supported pinned types: integer defaultRequire
and maxShiftBy, string defaultGroup and namespace, and no custom injection-point
or selector extensions. Unknown options and unsupported extension lists fail
closed. A malformed configuration can be logged and left unregistered by the
pinned runtime; startup exit status alone does not prove registration succeeded.

Every dynamic constant must reference an existing class-level bootstrap row,
even when bytecode never consumes it. Every bootstrap row must reference a
method handle and loadable argument constants. Dynamic names must be nonempty
unqualified names and cannot contain `.`, `;`, `[` or `/`; existing special-name
controls retain their separate policy. Every MethodType constant must contain a
valid method descriptor, even when it occurs only in an unused bootstrap row or
is entirely unused. MethodHandle and MethodType constants require class version
51 or newer. Dynamic constants require version 55 and invokedynamic constants
require version 51. The invokedynamic version control places tag 18 before its
bootstrap handle and requires the actual JVM rejection to identify tag 18, so
an unsupported tag 15 cannot mask that control. Consumed handles are limited to
254 effective parameter slots, including the receiver for virtual, special and
interface invocation handles. The supported HotSpot constructor allocator has
a separate conservative limit of 253 explicit parameter slots. Unused legal
handles and ordinary static declarations/calls retain their class-file limits.
These checks do not claim complete JVM bytecode or dynamic linkage verification.

CI restores fixture caches by the pinned-artifact script digest and operating
system, then verifies or repairs every pinned artifact. Only successful
provisioning is saved, under a new workflow run/attempt generation key. The next
run can restore that verified generation instead of repeatedly restoring an
immutable corrupt exact-key entry. Runtime tests still independently verify the
cached bytes; cache availability or a save denial never substitutes for integrity
verification.

## Local validation protocol and receipt scope

`--validate` captures source bytes under `.local-validation/work/<attempt>/`
while holding the checkout lock. It copies regular files rather than hardlinks,
checks the live and copied manifests, then makes captured source files read-only.
The clean build, unit tests, artifact provisioning, required JVM matrix,
packaged-JAR controls and supported-API checks all run from that private tree.
Generated cache files are not source inputs. Scan errors, source symlinks and
cache layouts that can hide tracked or protected inputs are rejected. Windows
junctions are rejected as well as symlinks. Untracked generated game-run, IDE and
Python cache directories are excluded; tracked files inside them remain source
inputs. Other untracked repository files remain in the captured manifest.

The effective Gradle user home, project cache and Mixin fixture cache are resolved
before source capture and use the same exclusions throughout the attempt.
Dedicated checkout-local caches are allowed, but cannot contain the checkout,
tracked files, protected source directories, Gradle properties or initialization
scripts. Full validation refuses task exclusions, external init-script arguments,
source/project switches and an option separator. Cache directory options must use
their supported explicit forms; JVM options cannot silently select cache paths.
The helper supplies a fresh build with rerun-tasks and disables build/configuration
cache reuse for its positive candidate checks.

Exactly one regular candidate JAR and both nonempty current reports,
`build/reports/verification/mixin-target.txt` and `mod-jar.txt`, are required.
A negative control against a deliberately broken copy cannot substitute for
the positive target check. Each gate rechecks the private source, candidate and
positive-report hashes. Publication copies and rechecks those exact JAR/report
bytes. The captured source manifest also records executable flags. Editing the
live checkout and restoring it cannot substitute another captured repository
file into the private build. Absolute live-checkout paths embedded in build
logic and external inputs are not covered by that copy guarantee. This isolation does not attest arbitrary external initialization,
machine configuration or processes that bypass the helper.
Selected Java, runtime and PATH executables, including checkout-local tools,
remain mutable machine inputs after their paths are resolved. The receipt does
not attest the executable bytes that actually ran.

Relative PATH entries are refused before output changes when rebasing them
would introduce a path-list separator from the checkout name; use absolute
PATH directories and explicit Java homes in that case.

On Windows, the launcher calls native Java with the verified wrapper JAR and an
argument list. Gradle properties containing shell metacharacters do not pass
through another batch parser. `JAVA_HOME` is authoritative; fallback lookup finds
native `java.exe` on the resolved PATH. The supported `JAVA_OPTS`/`GRADLE_OPTS`
grammar follows native double-quote/backslash argument parsing, rejects malformed
strings and cannot redirect the launch to another main program or Java argument
file. POSIX keeps the wrapper script; isolated temporary controls can read it
through `sh` on a non-executable mount.

Automatic raw-output migration, restoration, promotion and historical certified
move inspection are unavailable on Linux and native AMD64 Windows. The production
`require_certified_namespace_move()` gate refuses before ownership-marker creation,
certified preparation or native movement because no implemented primitive enforces
directory-membership exclusion. Linux also lacks source-object conditional rename.
The internal capability reason is
`certified raw-output movement is unavailable: no enforced directory-membership exclusion`.
The CLI reports the fixed diagnostic `Certified raw output movement is
unavailable on this host. Use --candidate for a private unvalidated build,
--validate for a private validated bundle, or retain the existing state for
reconciliation.` Other exception values remain redacted.
New ordinary builds keep their candidate output in a private workspace and do
not enter the certified publication path. Historical unresolved movement records
still require their original proofs. Full validation keeps public raw output in place, builds and
checks its private workspace, and can publish its independent verified bundle.
An unavailable optional raw promotion does not revoke that committed bundle.
Ordinary and explicit `--candidate` build-only modes record
`build_mode: private-candidate`, `private_candidate_retained: true` and
`validate: false` in both exact owner records before source capture or admission.
It uses a fresh private workspace, runs the supervised Wrapper and Gradle build,
checks the private and live source identities, and records candidate JAR hashes
with the exact build-step cleanup proof. It prints the exact JAR path under
`.local-validation/work/<attempt>/build/libs/<candidate>.jar`. The private
candidate selector requires matching settled owner and recovery records or a
complete recovery-first successor bound to the current public owner by its
predecessor digest. Both paths require a successful build cleanup receipt and
the original captured source and JAR digest. Selection leaves both journals
unchanged.
It identifies unvalidated build output and is not the validated-bundle selector.
The helper reports the private candidate path
without entering certified movement, export-capability preflight, the full
fixture matrix or bundle publication. Candidate completion cannot create or
advance a validation-success reference to that candidate; an independently
verified existing bundle can retain or reconcile its original reference and scope.
Existing recovery is checked before admission and can refuse a pending historical
move before a new candidate attempt starts.
The validated-artifact selector rejects candidate-only success. Interrupted or
uncertain process ownership keeps its original fence, including across mode
changes. Complete candidate work/recovery units remain pinned and counted against
the disk budget; no automatic retirement of their output ownership is claimed.

The following protocol details describe retained historical evidence and
cooperative journal controls. Their explicit modeled capability is confined to
tests and does not enable production movement or acceptance of old certificates.
Wrapper preflight precedes raw migration; a refused Wrapper check leaves old
output in place. The initial durable `migration-preflight` phase precedes origin
marker preparation and can settle without adopting live output. Preflight
completion must still prove no step was admitted,
no witness was recorded and no previous source was retained. A private no-move
completion instead binds its original workspace and exact step proof without
requiring ownership or absence of unrelated public output. Public-output replay
branches retain their destination-absence checks. Before preparing
an origin witness, the paired records enter `origin-preparing` with the exact
preflight directory identity. Any partial marker or anchor remains pinned, and
recovery refuses automatically, including failure while writing the first witness.
The exact `previous_output_identity` in both attempt records binds the original
native directory identity, random marker and separately retained hard-link anchor.
A replacement source cannot receive a new marker or become the restored original.
`previous_build_retained` is durable before restoration preparation; a private
ordinary attempt records an explicit false value in its first migration intent.

A modeled migration moves the whole previous raw tree into the attempt recovery
unit without replacement, and keeps it explicitly unvalidated. A no-worker
restoration requires the original build-step no-worker receipt, or a proved
failure before supervisor entry, plus an absent destination. An empty cleanup
receipt for another step cannot establish that the build launched no worker.
Restoration intent, interrupted status and the cleared active reference are
persisted together before a permitted rename. A started worker's receipt never
authorizes restoration or withdrawal of live output. Existing, linked or
uninspectable public output after a failed ordinary worker remains in place and
blocks checkout reuse. Exact cleanup and public-path absence can settle
interrupted bookkeeping without moving either tree, including older
ownership-pending records. Each admission reads the current attempt's absence
condition, including inherited restrictions, after Wrapper validation. A recovered
historical ordinary path requiring private promotion is refused on current hosts.
Positive no-build-worker proof settles the previous interrupted attempt; it does
not reserve the public output namespace. New ordinary attempts use the
non-publishing private candidate path; `--validate` selects a separate bundle.
Competing public output remains untouched by the helper. Checked absolute
cache paths and rejection of command-line init scripts do not isolate Gradle
user-home initialization or make its candidate validated.

Before a permitted no-worker restoration or private promotion enters the native
mover, a certificate binds the original proof, exact source and destination,
native directory identity, anchored random marker and complete byte inventory.
Promotion also checks the exact ordinary candidate or committed validation JAR
against both live output and certificate inventory. Cooperative controls accept
only an exact prepared source or exact completed destination after proof checks;
production inspection currently refuses at its capability gate. Both names
present, missing proof, changed bytes or uncertain identity retain both trees.
An older intent without a certificate cannot infer ownership from a present
public path. Direct ordinary builds interrupted before terminal bookkeeping also
cannot establish ownership of present public output from cleanup alone.

The Windows native primitive remains independently tested. It retains source
DELETE access without delete sharing and uses `NtSetInformationFile` with
`FileRenameInformation`, a retained destination directory and replacement disabled.
Its returned NTSTATUS controls completion. An interruption or unexpected pending
result retains directory handles, rename buffer and IO_STATUS_BLOCK until process
exit and fences later movement and inspection. The observation explicitly reports
`certified_publication_supported: false`. It demonstrates the observed source
identity and existing-file write controls. It provides no directory-membership
exclusion or production publication permission. Directory R/RH oplocks are advisory
for child additions or deletions and do not supply that boundary; see the
[Microsoft directory-oplock contract](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock).
Linux historical identities additionally require a native generation-bearing file
handle on the same boot and mount, but that does not supply conditional rename.

In the cooperative certificate protocol, Windows volume/file IDs and a retained
physical marker anchor identify the source. Every existing file is read under
native write exclusion. The inventory is bounded to 32,768 entries and 2 GiB.
Preflight tests descriptor capacity for both concurrent Python/CRT reader sets
using reserved descriptors during a complete inventory scan, with capacity for
marker entries and 32 bookkeeping descriptors. This checks descriptor capacity
and file-lease eligibility; it does not reserve all future native Windows HANDLE capacity or
guarantee later allocation. Actual write guards are acquired and checked again at
use; later resource failure retains state. Preparation carries the original
preflight identity into source-guard acquisition before any marker creation.
For the modeled final move, exact child files acquire hard-link anchors outside
the subtree. Original readers remain write-excluded until anchor identity and
new anchor guards verify. Anchor guards then span final inspection, native rename
and completion inspection, avoiding Windows' prohibition on renaming a directory
with open descendant links. The native primitive control demonstrates denied
original-path writes and successful rename with guards live. The link-specific
open traversal and rename condition are documented in the Microsoft filesystem
contracts:
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/133840e4-778e-44ca-9b41-da2323615075
and
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/87f86c9b-6c2a-4803-84b7-131a74a434fa.
These controls do not exclude new child entries. Cooperative completion tests
reject an observed membership mismatch, but a later check cannot provide the
missing exclusion. Production movement remains refused. Unknown native operations
own their guard stack until process exit; unwinding the caller does not release it.
No surviving-owner recovery contract after process loss is implemented.

An admitted private-output namespace is never automatically retired after a
modeled move. Every migration-preparation identity and original-output witness
also pins the complete work and recovery unit and any dependent bundle. A later
tree at the vacated source name cannot be deleted through a prior absence check.
The same retention applies after private failed-output withdrawal; an unavailable
or uncertain withdrawal preserves its original private location and both names.
Malformed or incomplete old owner records remain opaque and counted against the
managed storage budget. They cannot establish successful completion or replace
exact current cleanup evidence. No same-checkout ownership repair or atomic
retirement of protected history and its references is implemented.

Interrupted preparing state can resume in the cooperative model only with exact
paired records or their verified predecessor, no admitted certificate, the
original source identity and original proof. Partial preparation and anchors stay
retained. Before a fresh full validation, an exact optional preparing intent can
be retired only after positive no-certificate checks against both records,
original source identity and committed-bundle proof. No movement or deletion
follows retirement; an inherited public-path absence restriction remains. A
prepared certificate or unknown native operation stays fenced. A handled live
optional preparation failure can likewise retire only its positively unadmitted
intent while preserving its bundle, output and predecessor witness. Recognition
of an exact optional validated retry record permits a competing public
destination to remain untouched; move admission still requires absence. Before
incrementing a retry counter again, a verified preparing successor must settle
in the public journal. Failed settlement preserves its original predecessor
witness and cannot create an unwitnessed next generation. None of these
transitions authorizes automatic deletion, replacement or same-path retry after
an unknown result. The protocol concerns cooperative process interruption on the
same host, not power-loss durability or independent authority against forged
same-account owner records. Preserve the original checkout, both raw trees and
complete validation state; reconcile missing process proof independently and use
a separate fresh checkout for new work.

Preview options (`--dry-run`/`-m`, `--task-graph`, help and
version, daemon status and stop, including recognized abbreviations) skip the
helper's output migration and publish no new validated bundle. They run Gradle
in the live checkout, where configuration, plugins, user-home configuration and
explicit init scripts can modify outputs and other account-accessible files.
Completion cannot attest preservation of existing output or receipt bytes.
Preview profiling is refused because
Gradle writes reports even when task actions are skipped. Reused daemons are
refused for supervised builds and previews, and the mandatory `--no-daemon`
follows forwarded arguments. Missing Python, unsupported process containment or a locked filesystem
cannot produce a fresh success receipt.

The validated bundle's final rename is the single publication commit point.
Schema-2 receipts bind source, copied JAR/report hashes, positive-report identities,
redacted Gradle arguments and UTC validation time. They explicitly deny release,
security and game-acceptance authorization. Pointer, journal or raw-output
promotion errors after that rename are bookkeeping failures; the committed
receipt remains authoritative and later invocations reconcile the pointers.
Persistent auxiliary pointer repair failure does not block unrelated work when
the journal carries an independently verified committed-bundle reference. That
reference is preserved by successive attempts and pins the bundle against
retention. Reconciliation re-verifies that carried bundle and retries pointer
repair when filesystem writes become available; the reference cannot substitute
for missing or changed committed payloads.
An explicitly recorded latest validated bundle must verify at its exact ID;
reconciliation cannot fall back to a carried older success. A verified journal
reference is the single authoritative retention pin, so a stale auxiliary
pointer does not additionally protect an old bundle. Non-link wrong-type
auxiliary pointers are left untouched with a warning only after bundle proof;
links remain refused. Protected history beyond the disk budget requires complete
evidence retention and a fresh checkout, not moving a referenced bundle alone.
The same current-bundle refusal applies when the last-success pointer identifies
the latest attempt but its stale running journal has no bundle field.
When an attempt could have committed validation and its current bundle is
unavailable, reconciliation also reads the
exact attempt's regular recovery record in its real directory. A recorded
validated commit blocks fallback even if the public journal and success pointer
are stale. An unreadable, malformed, wrong-type or otherwise inconclusive pointer
or recovery record refuses before older-success repair; a genuinely absent or
valid older pointer does not invent a current commit. Known ordinary attempts
retain auxiliary-pointer repair from an independently verified carried bundle.
The latest-attempt journal and historical last-success pointer have distinct
roles. Raw file presence does not prove that the latest attempt passed. The CI
distributable selector requires the latest real attempt to lack the active-step key
and a valid committed bundle for its exact ID. A stale `running` journal is
accepted only with that committed proof; explicit failures remain rejected.
Verified bytes are copied atomically to a fixed upload filename, so literal JAR
names containing glob metacharacters cannot redirect artifact selection.
The bundle also retains and hashes the private build's complete reports and any
test-results directory. CI uploads those attempt-specific paths and the retained
failed or unresolved private diagnostics separately from the earlier ordinary
build's live report paths.
After cleanup proof, regular matrix diagnostic files are retained byte-for-byte
with SHA-256 records under `recovery/<attempt>/mixin-matrix/` before private
workspace deletion. The workspace and its parent must be real directories;
enumeration errors preserve the source. Each copy is synced and verified under a
non-upload temporary name before atomic no-replacement publication. A partial or
uncertain copy is retained without occupying the final diagnostic name.
Run `python3 scripts/local_build.py --retain-matrix-diagnostics` (use `python` on
Windows) when the exact record reports pending retention. New build admission
reconciles this pending retention before replacing the latest attempt. The
command checks both exact owner records under the
checkout lock, including a terminal recovery record newer than the public one.
Recovery-first updates include the SHA-256 of the exact predecessor public
record in their first durable write. A restart can settle that transaction or
the precisely supported older retention-only split. Arbitrary legacy divergence
without a predecessor witness remains a refusal. Late cleanup proof can make a
previously unresolved exact attempt eligible; a missing receipt cannot.
Completely read regular files that fail producer-record validation are preserved
under a separate `mixin-matrix-quarantine` directory in the exact recovery unit.
Each `quarantined_matrix_diagnostics` row binds `source_path`, copied `path`,
`bytes`, `sha256` and the fixed `invalid-producer-record` classification. Both
the original source and copy must still match; the original workspace and
recovery unit remain protected after pending retention clears. Reconciliation
cannot remove or alter an existing quarantine inventory. Only valid records enter
`retained_matrix_diagnostics` or the checked export selection. This permits
proved malformed records to settle without deleting their sources or preventing
later build admission. Failed enumeration or reads remain pending I/O failures;
they do not establish invalid producer bytes or authorize quarantine settlement.
When `MATRIX_DIAGNOSTICS_EXPORT_PARENT` and `GITHUB_OUTPUT` are supplied, the
command can publish checked diagnostic files outside the checkout. It emits
only their exact absolute, glob-free filenames through the multiline
`matrix_diagnostics` output. A later directory addition cannot enter this
selection. Existing selected bytes remain mutable and require validation after
download. Repository retention-copy I/O failure can still export directly from
the exact cleaned private workspace, preserving the original failure and pending
record. The checked uploader never falls back to a rejected recovery or workspace
glob. The general diagnostic artifact separately includes standalone files;
that upload does not establish checked retention or validated provenance.
CI repeats isolated verification against the external workflow-owned source
manifest before reading retry state or invoking checkout code. Both `checked-v1`
and `checked-v2` retention helpers receive neither the external export parent
nor `GITHUB_OUTPUT`. Only the workflow-owned reader selects exact upload files.
It independently checks the declared capability, terminal owner/source records,
applicable cleanup or committed-bundle proof, complete schema and diagnostic
bytes. A failed retention call does not prevent a proved retained inventory from
being exported; the original failure remains the step outcome. This also covers
a recovery-first retained inventory whose public journal update timed out.
Pending workspace-only data requires the exact authenticated committed validation
bundle, or a terminal build-only candidate with its exact successful final build
receipt. A failed matrix validation may instead bind its exact recorded final
matrix admission to the matching terminal worker cleanup receipt. An earlier
step receipt does not authorize fallback after a later failed or interrupted
validation. Old records without sufficient final proof remain
refused. Terminal retained records without a capability field remain supported
without executing an unknown older CLI. When a legacy retained inventory has
no cleanup receipt or committed bundle, checked export establishes only the
recorded diagnostic bytes. It does not prove process cleanup, clear ownership
fences or authorize another worker. Unknown capabilities, pending moves and
unresolved inner matrix records remain refused. The source digest comes from
the inventory actually verified by the subprocess, without reopening a mutable
baseline. Directory membership and bytes are checked again after export; upload
consumes only explicit checked filenames. The reader never repairs journals.
The exact selection also includes `matrix-diagnostics-reference.json` for both
retained and workspace-only diagnostics. Its schema-1 record binds attempt,
owner status, verified source identities, selection mode and every diagnostic
member's filename, byte count and SHA-256. The workflow-owned
`legacy_retained_diagnostics.byte_reference` log entry records the reference
filename, byte count and SHA-256. A download consumer must first authenticate
those reference bytes against the log, then require exactly the referenced
diagnostic members and compare each member's actual size and digest. The
reference is a byte-comparison record, not post-return write exclusion, proof
of independent execution, process-recovery authority or security acceptance.
General head and merge diagnostic uploads separately exclude `.jar` filenames
with any ASCII letter case, including inside private and recovery report trees.
A capability identifies a compatible command and transport; it does not replace
owner proof or establish independent trust. Auxiliary retry and checked diagnostic
upload retain `continue-on-error`; source, cleanup, validation, receipt and JAR
gates remain required. Checked retained and standalone diagnostics have separate
upload paths, and neither is a validated artifact input.
For a differing merge tree, the merge job restores the same pin-keyed fixture
cache before its independent local validation. The key hashes the actual merged
artifact definition file, and provisioning still verifies every restored byte.
No head receipt or merge validation gate is reused merely because a cache hit
occurred; equal-tree reuse continues to require the independently checked trees.
An inner matrix active record, failed-observation marker or matching observation
staging entry preserves and pins the whole private workspace and its recovery
metadata. A valid outer cleanup receipt does not satisfy that inner protocol.
Old proof is pruned only after the replacement latest-attempt journal is durable.

CI independently checks the full physical event-source inventory before any
Wrapper or Gradle execution and after complete local validation. The final
committed receipt must describe that exact source inventory before the JAR is
exported by that same external verifier. Workflow bootstraps and the verifier
use the absolute runner Git installation outside the checkout. Inventory
schema 2 records `checkout_executable` from the same stat observation as the
physical file check. POSIX 100644 entries reject any execute bit; 100755 entries
require owner execute. Windows records its actual CPython path-based stat flag,
not an ACL access decision. Receipt comparison never re-reads source modes to
replace that boundary observation. Both positive reports must be verified
payload members, and the physical bundle must have exactly its one listed JAR.
Local use may set `LOCAL_VALIDATION_GIT` to an absolute executable outside the
checkout. GitHub Actions rejects that override and retains its fixed runner
installation. Positive reports must contain non-whitespace bytes observed during
the same read that verifies their digest. Physical JAR matching follows the
producer platform's native filename rules and still rejects extra or unlisted
JARs. The receipt and sole physical JAR must also have identical path spelling,
even when the host's filename matching ignores case. Export retains the staging
file identity across writer close and acquires native write exclusion before
hashing. Linux uses a read lease, checks it throughout both hashes and provisional link creation,
and refuses a pending or completed lease break without reacquiring it. Windows
retains a read-sharing handle that excludes existing or new writers and deletion,
including writable mapping controls. Unsupported native/filesystem capability
fails closed. The guard covers staged hashing and the complete final-name hash.
Linux may forcibly break it between a check and the native link; every final name
is provisional until the verified path/digest reference returns. A lost guard
rejects that reference even if the provisional name exists, and upload never
selects a file by its name alone. Mandatory downloaded-byte validation remains
required after the guard ends. Timestamp and descriptor metadata checks
remain supplementary; they cannot replace native content exclusion. Because pathname
unlink cannot atomically compare ownership, export cleanup leaves destination and
staging names untouched. A verified publication reports its retained staging name
with `ArtifactCleanupUnconfirmed`; failed publication preserves the primary error,
reports retained unverified names and emits no upload path. Reclamation is a
separate owner operation. The extra retained name does not revoke verified bytes.
Glob metacharacters and literal component escape characters in an export
destination are refused before output creation; Windows path separators remain
supported.
The mandatory local suite's native artifact tests use the default `tempfile`
filesystem. After Wrapper verification and before Gradle, validation runs a
supervised probe in the same private working directory and child environment as
its unittest gate. Linux needs enabled read leases on that volume;
users may select a supported volume with an absolute `TMPDIR`. Relative values
can resolve differently in a private checkout. Positive export fixtures use a
glob-safe allocator shared with a separate preflight probe. The allocator may
fall back to a writable working-directory ancestor when the configured-temp
ancestors cannot be used. The supervised probe and unittest use the same
selection context. Both the native-control volume and the selected
positive-export volume must pass write-exclusion checks before Gradle. These
prerequisites never skip a failed native check or make timestamps sufficient.
Staged exports retain separate full path and descriptor metadata observations
because Windows Python can expose different ctime meanings through those APIs.
Original file identity, compatible metadata fields and the complete staged bytes
must still agree.
Standalone exports need no `GITHUB_OUTPUT`; Actions and explicit merge outputs
require their output destination before verification and publication.
The verified JAR is copied under `selected-artifact.jar` outside the project,
and its digest and byte count are included in the final source observation.
Candidate code does not reselect a newer bundle before upload. Independent
download verification still compares the actual uploaded bytes to that result;
same-account modification after export is not prevented by this protocol.
The dependency verifier retains the exact parsed report handle, exports and
rehashes those bytes into an external checked report copy, and logs its SHA-256
and byte length separately from the source boundary records. Current consumer
acceptance requires downloaded JSON bytes to match that export record. The
producer account can still modify inputs, verifier tools, baselines, logs or
exported files; these observations do not attest an independent sandbox or the
exact inputs Gradle read.
Workflow triggers and coverage must be assessed for the selected branch. On
the 26.3 maintenance proposal, the full `ci.yml` workflow is manual-only; its
pull-request-only merge-integration jobs are not reachable from that event.
The automatic maintenance workflow binds the actual push or PR merge source,
including ordered merge parents, and performs bounded ordinary Linux and
Windows regressions, a build, and static API checks. This is not the full
merge-integration suite. A later mergeability observation cannot replace the
executed source identity. These jobs do not configure protected-branch rules
or integrate a branch, and same-account modifications remain outside the
independent-attestation claim.

Preview execution keeps its own `latest-preview.json` process-ownership journal
and bounded `preview-recovery` history. It does not replace the latest real
attempt. Ordinary operations check prior process proof read-only before another
initial probe; journal, pointer and raw-output repair follows successful host
preflight. The narrow
standalone `--stop` route uses its own state lock so it can run while an ordinary
operation holds the checkout lock; it never clears those ordinary journals.
Ordinary probe intent and stop admission are serialized by the daemon-control
lock, which remains held through the main probe and is released afterward.
Each later ordinary step takes the same lock to reconcile stop state and persist
its active-step intent before supervisor entry, then releases it during runtime.
Stop checks the main probe marker and both ordinary active-step references while
holding the control lock; an unproved reference refuses stop even if a worker has
not yet been born. Original completed proof permits stop without journal repair.
A separate bounded `journal-access` lock serializes stop's reads of public owner
journals with their atomic replacement. It never spans worker execution and
does not acquire the ordinary checkout lock.
Its distinct contention timeout remains fatal at admission before supervisor
entry. A successful ordinary worker with its exact nonempty cleanup receipt can
leave a pending completion record in recovery. Retry repairs only the matching
successful `candidate-built` result. For direct ordinary builds without a private
move certificate, caller loss before that terminal status leaves `running` and
does not authorize reuse of present raw output. Missing, failed,
empty or mismatched proof refuses, and this does not create a validated bundle.
Validation publication first persists `started` in both exact owner records and
clears the final active-step reference in the public journal. A timeout at that
boundary prevents bundle commit. Two matching `not-started` records can establish
that a failed attempt never reached publication even if the auxiliary pointer is
unreadable; old, unknown and partially advanced records retain strict checks.
In the cooperative recovery model, an exact terminal promotion record can clear
an inherited absence restriction only after certificate inspection and verification
of the same committed bundle. Current production inspection refuses at its
capability gate. A timeout after validated-bundle commit is a bookkeeping warning.
Eligible cleanup continues while unresolved
move, diagnostic or inner matrix state remains retained.
Stop retains its lock throughout execution, so later ordinary admission refuses
before writing intent or launching work. This narrows stop availability; it
does not provide an independent worker-birth/cancel handshake or force-stop for
an active unknown worker. Stop never acquires the main checkout lock. Each Linux
initial-probe scope also retains its own `host-preflight.json` intent when cleanup
is unknown. The README recovery procedure requires independently proved process
teardown (or a confirmed full-host kernel restart), preserves the incident, and
never manufactures an absent cleanup receipt. Initial-probe terminal proof
is not recovered independently: caller death after
cleanup but before marker removal can still leave this conservative refusal.
No-worker
cancellation has an explicit cleanup receipt; uncertain cleanup keeps the active
step, workspace and output for reconciliation. A valid receipt reference is
cleared by separate atomic writes to the journal and preview recovery metadata
before retention may prune its directory. A retry repairs the recovery metadata
if only the journal write completed. An unrelated ordinary build can
retain a completed preview journal when its auxiliary history is unavailable;
a new ordinary preview cannot overwrite that journal until required repair
succeeds. An independent stop with proved terminal cleanup may first preserve
its exact journal without replacement under
`daemon-control/retained-preview-journals/<attempt-id>.json` if its old auxiliary
record remains unwritable. Each retained journal and its original
`preview-recovery/<attempt-id>/` directory form a protected unit, including all
original receipts. The retained units plus a new owner must fit the existing
attempt bound, and archive-plus-unit bytes must fit the existing history budget.
Unproved cleanup, failed or conflicting preservation and exhausted budgets still
refuse before dispatch. This is a bounded terminal-history handoff, not process
cleanup proof or a general retirement operation. Linked or escaping recovery
paths remain refused. Initial attempt
metadata is staged before its managed recovery directory becomes visible.
Retention first renames old
recovery, preview and bundle directories into a retired staging namespace;
interrupted deletion is reclaimed before the next operation.

On Linux, each runtime is owned by a child-subreaper guardian. Orphaned
descendants, including separate sessions and nested guardians, are adopted,
stopped and reaped before process cleanup is published or acknowledged. A
cleanup sweep deadline retains guardian custody and triggers another cleanup
attempt. The caller's bounded wait can fail while that surviving owner continues;
process proof alone does not authorize retry. The first reaped worker result is
retained across retries, and its remembered numeric PID is never signalled after
reaping. The expired deadline still fails that invocation. After the worker inherits its own capture descriptors,
the guardian redirects its inherited stdout and stderr to the null device while
retaining original process custody. A cleanup retry therefore does not hold a
parent's captured-output EOF open. Inventory and individual signal errors do not
skip the nonblocking reap sweep;
only `ECHILD` establishes completion, and a live hidden child keeps cleanup
unconfirmed. `waitpid` must establish that no
children remain; a zombie main thread is not treated as proof that its live
threads stopped. Unrelated users' procfs records are not read. Each nested
runtime has a cleanup boundary before the next runtime begins. The owner requires
an explicit completion message after cleanup, even when its inherited `SIGCHLD`
disposition discards child exit status. Journaled local-build steps and standalone
matrix runtimes retain a process-only sidecar at `<final-receipt-name>.process.json`, with status
`processes-stopped-and-reaped`, before the guardian sends its completion message.
The live caller checks its exact guardian PID and independently observed worker
PID/result, confirms guardian termination and every caller configuration/control
close, then publishes the existing final `stopped-and-reaped` receipt. Only that
final receipt supplies retry authority. Lost acknowledgement can still preserve
the final receipt after those positive checks while failing the invocation.
Caller death, a bounded wait that expires before proof, an unreturned guardian or
trampoline process constructor after entry, and uncertain caller descriptor
retirement remain fenced. A later process-only sidecar cannot replace missing
caller confirmation. Guardian launch-pipe rollback uncertainty also suppresses
its process-only proof and positive acknowledgement. Every standalone
matrix command holds its independent nonblocking `mixin-matrix/matrix.lock` for
the complete CLI, without taking the outer build lock. Once per command, before
its first intent or native preflight, it verifies the real receipt publication
and read protocol on the selected filesystem. Before each runtime and preflight,
it defers cancellation before publishing a complete flushed and fsynced temporary
file as an atomic, no-replacement `active.json` intent naming a unique
cleanup receipt. Strict matching proof is the only way to clear that intent and
admit another runtime or invocation. Linux publication requires atomic
`renameat2` with `RENAME_NOREPLACE`; Windows uses no-replace rename. A committed
receipt immediately has one name, so publisher death after publication does not
invalidate it. The same complete-file publication protocol writes schema-2
`observed.json` with the expected attempt and every independently known worker
PID and exit code. Protocol and callback observations survive later cancellation,
delivery or transport errors, and lost guardian acknowledgements. Schema-1
historical observations remain strict constraints on their original result.
Schema-2 observations require an object, including an empty object when no worker
evidence is known; null remains malformed and preserves the active fence. A later
reconciliation error remains primary while retaining saved worker delivery evidence
in its exception chain, so CLI diagnostics do not block on a known full pipe.
New schema-2 active intents persist `observation_phase: unentered`, then durably
replace it with `required` before a backend can expose a worker result. Recovery
requires a complete observation after that boundary even when neither a staging
file nor a refusal marker could be created. Receipt-only recovery requires a
durable unentered phase and an exact no-worker receipt. Legacy receipt-only
records have no such proof and remain fenced; complete legacy observations are
still verified. This closes loss of caller observations without claiming general
recovery from abrupt admission or outer-owner loss.
Retries repeat exact identity, type and status checks. Any matching observation
staging entry, including incomplete bytes, preserves the active fence. A caught
publication failure also attempts an explicit refusal marker and retains live
observations in memory. A fresh process cannot discard a partial write and accept
a receipt that conflicts with a result already observed. A committed mismatch
stays rejected after
caller death. A complete intent committed before native admission still requires
its exact receipt after caller loss; absence of admission cannot be inferred.
Cancellation at the protected prelaunch checkpoint can publish no-worker proof.
Proved numeric nonzero results, including 127, still aggregate;
unknown cleanup stops the command and remains blocked across caller crashes.
Cancellation recorded during failed-result reconciliation, active-intent removal
or deferred-handler restoration aborts before the next JVM. Only proved numeric
fixture failures without pending cancellation can continue the matrix.
Trampoline readiness and pipe EOF do not positively prove exec. A
signal-terminated Linux command conservatively remains an unconfirmed-startup
failure even when that signal may have occurred after exec.
Completed receipts are retained, including after recovery from death between
receipt publication and intent removal. This does not claim power-loss
durability, recovery after guardian loss without exact completed proof, or hostile
same-account resistance. A lost acknowledgement fails that invocation even when
a committed receipt permits the next invocation to reconcile.
Guardian and signal-reset Python
executables start in the caller directory with only the interpreter loader
allowlist. An inherited anonymous descriptor carries the selected worker
command, directory and environment until exec; these values are not placed in
the process arguments. The local build helper and fixture matrix anchor their
caller-derived relative loader directories before changing directory, while
the runtime API preserves an explicitly selected worker environment. A caller
directory containing a loader separator or token marker (`:`, `;` or `$`) cannot be used to anchor
relative or empty entries; that ambiguous conversion is refused. Already
absolute and leading origin-token entries remain unchanged. An entirely empty
`LD_LIBRARY_PATH` remains empty, while empty entries within a nonempty list mean
the original caller directory. Status messages are best effort. Both CLI entry
points finish any failed status-stream flush after work and cleanup return, so
CPython finalization cannot replace the intended exit status. An active worker's
original output descriptors are not redirected by a status-message failure.
After proved matrix output-delivery failure, further CLI diagnostics are retained
in `mixin-matrix/diagnostics-<id>.json` without writing again to potentially full
pipe destinations. Only after work and cleanup finish does finalization prevent
buffered output from retrying those failed pipes. Diagnostic storage failure
cannot make the command successful.
Typed output-delivery errors are recognized directly, through cause or context,
or through an attached delivery error before any fatal diagnostic is printed.
Cancellation, timeout and cleanup failures remain fatal while those streams are
marked unusable; they cannot be converted into aggregatable fixture results.
Windows uses one native debug-event owner
for every nested request. It retains duplicated creation handles before worker
execution, continues each process exit event and waits for that exact handle to
signal. Job accounting and numeric PID lookup are not exit proof. Each nested
registered request waits for an authenticated acknowledgement for its own complete
subtree before returning or writing a receipt. A positively observed refusal
before any request or worker can instead prove empty cleanup after closing
acquired resources, including a known no-request inherited-owner refusal.
The helper still requires its own completed receipt publication. Loss after
owner cleanup proof but before that publication, or loss of the nested terminal
acknowledgement, has no durable replay protocol and remains a refusal.
Native pipe acquisition owns its CreateFileW retries within the shared
connection deadline. Unknown acquisition, ownership transfer or close outcomes
cannot produce empty proof. Cancellation before exchange admission sends no run
request; after admission the actual subtree result remains necessary.
Relay duplicates use binary mode to preserve worker bytes while retaining CRT
append and current-offset semantics for files; caller descriptors keep their
original mode. Ownership bookkeeping is allocated before resource acquisition.
Rollback closes every known descriptor even after ambiguous thread start, and a
late target cannot claim those closed descriptors. Opaque partial pipe creation
cannot authorize empty cleanup proof. Native cleanup failures take precedence
under a shared lock and cannot be overwritten by concurrent ordinary transport
errors. An uncertain thread join retains failure while closing other known
resources; a false liveness observation alone is not exit proof.
The actual positive message-mode reply initiation and retained-failure check
share one gate. Each reply owns its duplicated pipe handle, buffer and original
overlapped write operation. Completion and cancellation drain outside the gate,
so a blocked recipient does not delay failure retention. A previously initiated
write can finish after failure retention; no new positive write may start then.
Emergency failure publication shares this same admission lock. A definite native
synchronous pipe disconnect has no pending write and is a delivery failure after
private-handle cleanup; it does not contaminate unrelated scope cleanup. Unknown
startup outcomes still withhold proof. Combined cleanup failures preserve secondary
relay delivery evidence alongside their original cause. Receipt callback failures
also retain independently known output-delivery errors, and catchable interruption
marks a known failed status pipe before final flushing. Native closed-peer controls
accept either synchronous refusal or asynchronous terminal completion only with
the corresponding original-operation and exact-once handle cleanup evidence;
asynchronous observations never claim that no operation started. Emergency cleanup
retries unaccepted termination requests on retained unsignaled process handles.
For a pending creation event, an accepted stop is retained with that exact event;
a continuation failure retries continuation without repeating the accepted stop
through its borrowed handle. A continued event-only exit can complete the sweep
after every known obligation is drained. An unobserved queue cannot establish
that condition. Original owner failures remain and emergency cleanup cannot
invoke a successful receipt callback. The standalone native emergency-root marker
contains only measured process-handle observations; separate supervise callback
controls establish receipt refusal, and no literal `receipt_issued` assertion is
included in the native marker.
Cancellation does not prove completion, and pending operation resources remain
owned until a terminal observation. Native initiation and opaque extension error
cleanup have no promised time bound. The listener target closes its own spare
endpoint only after acceptance stops, even after an ambiguous thread start or a
refused owner join. Exchange or relay join refusal does not skip independent
known-resource cleanup. Unsettled relay I/O at its deadline still withholds the
receipt and has no stronger durable recovery guarantee.
Per-scope kill-on-close Job Objects remain
fallback containment; ambiguous transport or native cleanup failure provides no
receipt. Ctrl+Break joins Ctrl+C and termination in the deferred cancellation
protocol. Windows invalid-handle debugger compatibility uses the actual loaded
system NTDLL image and child image base. Its named dispatcher export and the
documented x64 PE exception table establish the function boundary; missing or
unrecognized origin metadata leaves the exception with the application's normal
dispatch. Explicit application exceptions retain their handler and failure
behavior. Worker-controlled native exception-record construction remains outside
this correctness guarantee. See the [PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
and [x64 function table](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64)
contracts. Linux preflight checks the procfs PID namespace hierarchy and enables
subreaping in a disposable child, proving that its non-dumpable PID is visible
and reaped without changing the caller's subreaper state. Its retained pidfd
allows bounded escalation and exact exit proof even when inherited SIGCHLD
handling auto-reaps children. Unconfirmed probe cleanup cannot publish an empty
receipt. A raw `pidfd_spawn` errno also cannot prove empty cleanup because libc
does not expose independent internal wait and close outcomes. Receipt filesystem
support is checked before moving
prior output. Cleanup failure retains an unresolved attempt and never substitutes
a timeout or worker exit for descendant cleanup proof.
Simultaneous forced destruction of every containment owner requires an external
host supervisor; local receipts are not a machine-wide execution attestation.
Standalone admission does not verify the existence of a separately protected
outer owner. A managed-reuse refusal and avoidance of reused numeric PIDs cannot
stop work surviving outermost-guardian destruction; that case needs a surviving
external owner or independent operator reconciliation.

`JAVA_HOME` selects the compiler. For each major required by the branch's runtime
matrix, set `MIXIN_JAVA_<major>_HOME` (or the supported `JAVA_HOME_<major>_X64`
fallback). The matrix does not search `PATH` for runtime JVMs. For Java 8,
`JAVA8_HOME` is the next fallback; for Java 25, `JAVA_HOME` is the next fallback.
`MIXIN_RUNTIME_JAVA_HOME` is the per-fixture runtime selection passed by the
matrix; it does not replace the compiler pin. Relative tool paths are bound
to the original checkout before entering the private tree. Command-line init
scripts are refused during validation; external Gradle user-home initialization
still follows Gradle behavior and remains outside the captured source claim.

Retention targets three recovery attempts in total and three validated bundles
in total. Protected entries count toward those targets: two protected recovery
attempts leave room for at most one unprotected attempt, even below the disk
budget. Protected private-move records and their required bundles can exceed the
targets; the active attempt and last successful bundle remain protected.
Workspaces and their recovery metadata are pruned as one unit. Older unprotected
entries can also be pruned to meet the 2 GiB history budget. If protected history alone exceeds that
budget, preserve the complete checkout and state and use a fresh checkout.
Moving a referenced bundle or clearing its pointer cannot make the original
checkout reusable. These limits bound local recovery storage; they do not provide
permanent evidence retention.

Helper-owned progress, failure records and receipt arguments omit full commands
and redact forwarded values, including timeout failures. Child Gradle, JVM or
fixture output can still print values and is not comprehensively sanitized.
CI requires the packaged bytecode control and full local-helper validation on
Linux and Windows, with every existing independent gate retained. Each CI result
applies to its actual inspected commit and host/runtime conditions; adding a
workflow requirement alone does not establish that a native run has passed.
Installed-client, graphical, hardware-GPU, multiplayer, security and independent
review requirements remain separate. This workflow never authorizes automatic
PR merging.
