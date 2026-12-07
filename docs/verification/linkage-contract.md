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

After an ordinary build's Wrapper preflight succeeds and immediately before the new
build, the whole previous build tree is atomically moved into the attempt's
recovery directory. A refused Wrapper check leaves it in place. Filesystem refusal preserves it and
stops the build. Its previous journal status is recorded, but recovery data
remains explicitly unvalidated. A failed started ordinary worker leaves any
existing, linked or uninspectable public output in place and records an
unresolved directory-ownership decision, even after process cleanup is proved.
Later builds and previews refuse that checkout;
the complete old checkout and state are retained while a fresh checkout permits
new work after any missing process proof is independently reconciled. Failed
private validation output can still be retained separately after its cleanup
proof. Cancellation between migration and a build-worker launch
restores the previous raw tree only before entering the supervisor or after its
explicit no-worker cleanup proof, with no replacement output at the destination.
An uncertain or already-started worker keeps the tree in recovery.
A failed step-journal write before supervisor entry is a known prelaunch
failure. An empty cleanup receipt belongs only to its recorded step; a later
validation step cannot establish that the earlier build started no worker.
Known no-build-worker paths never withdraw competing live raw output.
Raw migration intent is persisted before moving the directory. Restart recovery
can complete a no-worker rollback with an atomic no-replacement rename. A live
destination conflict, missing cleanup proof or uncertain directory ownership
after a started worker blocks automatic reuse and retains both outputs. A
process receipt does not establish exclusive ownership against producers that
ignore the helper's checkout lock.
An interrupted started-worker transition, including an older ownership-pending
record, can finish without moving either tree only after exact cleanup and live
path absence are rechecked under the checkout lock. The old tree stays retained;
no started-worker cleanup receipt authorizes restoration or withdrawal of live
output. Before any no-worker restoration, `restoration_pending` is persistently
recorded in the journal, including recovery from migration-pending state.
New restoration intents persist a move certificate before the rename. The
certificate binds the exact no-worker proof, source and destination, native
directory identity, an anchored random marker and the complete directory and
file inventory. Recovery accepts only the original prepared source or its exact
completed destination. Both names present, mismatched bytes, a missing proof or
unavailable identity support refuse without deleting either tree. An older intent
without this certificate still cannot infer ownership from a present public path. Same-checkout owner repair and atomic retirement of
protected history and all its references are not implemented recovery commands.
After exact cleanup, restart recovery persists the interrupted status, cleared
active reference and restoration intent together before the no-replace rename.
Caller loss before that rename therefore leaves a readable record. A recovered
absence of public output remains a condition through the next ordinary
attempt's Wrapper validation and guarded admission. That attempt skips migration
and refuses a competing live tree without moving it or the retained history.
On supported Windows hosts, its ordinary build runs in a captured private
checkout and promotes output only by atomic no-replacement rename. On Linux,
recovered absence still does not make this ordinary retry completable: native
source-bound promotion is unavailable. Use a fresh checkout or full validation
and its independently committed bundle. A producer creating public output during the
admission-journal write or execution therefore cannot have that tree cleaned or
replaced. Checked absolute cache selection is retained and command-line
init-script arguments are refused on this recovery path. Gradle user-home
initialization still runs and can mutate account-accessible output; argument
validation is not isolation of that configuration. The resulting candidate is not validated.
The first private migration intent persists `previous_build_retained: false`.
Initial ordinary migration holds the original source object across admission
and records `previous_output_identity` in both attempt records before rename.
Its random marker, retained hard-link anchor and native directory identity bind
the original raw tree. Restoration without a prepared certificate must verify
that original witness before certifying the retained directory. A replacement
tree, missing anchor or legacy no-origin journal remains refused; a pre-move
interruption can identify the still-public original only through the same witness.
Private promotion uses the same pre-rename certificate, bound to its successful
build receipt or exact committed validation bundle. This covers caller loss on
either side of the no-replacement rename. Direct ordinary builds still cannot
recover present public output from worker cleanup alone when interrupted before
terminal candidate bookkeeping; they retain the independent ownership refusal.
Existing Linux certificates require a native generation-bearing file handle on the same
boot and mount for inspection. New automatic Linux certified moves refuse before
any old output displacement or move preparation: `renameat2` cannot condition
the source leaf on a retained directory object. A cooperative lock or another
pathname check does not supply that missing boundary. Full validation retains
its independent committed bundle. Private output may be cleaned after verified
completion when no move or recovery remains pending; an unresolved move or
refused failed-output withdrawal preserves the original private location.
Windows movement retains
DELETE access without delete sharing and uses `NtSetInformationFile` with
`FileRenameInformation`, a retained destination directory and replacement
disabled. The synchronous call's returned NTSTATUS controls completion; an
interruption or unexpected pending result retains both handles, the rename
buffer and IO_STATUS_BLOCK until process exit and refuses further moves.
Windows certificates require volume and file IDs plus the
retained physical marker anchor. Every file is read under native write exclusion;
identity, exact inventory and original proof are all required at recovery. The
inventory is bounded to 32,768 entries and 2 GiB. Preflight holds that complete
inventory plus 32 reserved bookkeeping descriptors before prior output can move
or preparation becomes durable; it checks real resource capacity and file lease
eligibility. Guards are not released early to disguise a descriptor shortfall.
Later phases repeat the checks rather than relying on future resource stability.
The retained rename handle binds the directory object; it does not freeze all
child names or establish protection from hostile same-account mutation. Exact
original proof, marker and complete inventory checks remain required.
Preparation uses the directory identity returned by preflight, and holds its
source guard before creating any ownership marker. A replacement at that
boundary is refused without writing a marker into the replacement tree.
For the final move, exact child files gain hard-link anchors outside the moved
subtree. Each original reader remains under write exclusion until its anchor
identity and new anchor reader's guard have been accepted. All anchor guards
then span the final prepared check, native rename and completion inspection.
This arrangement is necessary because Windows rejects a directory rename with
open descendant links. The original child path still resolves to the same
write-excluded file object, while the retained open refers to its external link.
Native tests must demonstrate both original-path write denial and a successful
rename with these guards live. Anchor names are retained, never deleted by an
assumed pathname-ownership check. An unknown native operation also owns the
guard stack until process exit; unwinding the caller does not release it.
The protocol does not freeze new directory entries or directory membership
against arbitrary same-account mutation. Such a mismatch still refuses during
the completion inventory; it is not independent authority or a content-addressed
immutable directory publication guarantee. The committed validation bundle and
its checked export retain their separate exact byte requirements.
The Windows link-specific open traversal is documented in
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/133840e4-778e-44ca-9b41-da2323615075
and its rename condition in
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fsa/87f86c9b-6c2a-4803-84b7-131a74a434fa.
An admitted private-output namespace is never automatically retired after the
move returns. Final cleanup and later history pruning pin its complete work and
recovery unit and any dependent bundle, including when a source directory
reappears after completion. The same retention applies after private failed-output
withdrawal. No source-absence check can authorize a later pathname-based recursive
deletion. Owner reconciliation remains necessary and protected bytes still count
against the managed storage budget. An unrelated malformed old regular owner
record is retained and accounted without adopting its contents; exact current
records and required cleanup references remain fail-closed.
Unsupported filesystems refuse
the optional raw-output move; a committed validation bundle remains authoritative.
Interrupted certificate preparation can resume only with exact paired records
or their predecessor witness, no admitted move reference, positive public-path
absence, the original private source and original proof. A new certificate keeps
all partial earlier anchors and files. Unknown state remains refused. This is a
same-account process interruption protocol, not a power-loss guarantee or an
independent defense against a producer deliberately forging owner records.
For an optional promotion after bundle commit, a handled failure known to occur
before native-mover entry may retire only the new preparing intent from that
live invocation. Its durable successor records the exact predecessor and any
inherited public-path absence restriction. Partial preparation and private output
remain retained. A later invocation cannot infer this unentered result from a
stale preparing record, and an inherited restriction is never cleared by the skip.
During full validation, the helper keeps any existing live raw tree in place
while building and checking its private workspace. Only after the validated bundle commits may
private raw output be promoted to an absent live path using an atomic
no-replacement rename. Existing or newly competing live output is left in place.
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
The command can publish a complete checked diagnostic directory outside the
checkout when `MATRIX_DIAGNOSTICS_EXPORT_PARENT` and `GITHUB_OUTPUT` are supplied.
Only the final verified directory is exposed as the `matrix_diagnostics` step
output. Repeated repository copy I/O failure can still export directly from the
exact cleaned private workspace, retaining the original failure and pending
record. No uploader falls back to a rejected recovery or workspace glob.
CI repeats isolated verification against the external workflow-owned source
manifest before reading retry state or invoking checkout code. After a real
validation step, it calls the helper only if the same exact current record
declares `matrix_diagnostics_export: checked-v1` and contains pending or retained
diagnostics. Both retention fields existed before the retry CLI. An older
helper's retained inventory goes through the isolated workflow-owned reader,
which checks the exact terminal owner pair, source digest, relevant cleanup and
bundle proof, complete diagnostic schema and bytes before exporting. It neither
repairs journals nor executes the old helper. Older records with no retained
inventory are skipped. The capability selects a compatible command; it does
not replace owner proof. The auxiliary retry and checked diagnostic upload use
`continue-on-error`; source, cleanup, validation, receipt and JAR gates remain
required. Checked retained diagnostics and standalone diagnostics have separate
upload paths. Neither is a validated artifact input.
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
filesystem. Validation probes its real write-exclusion support after Wrapper
verification and before Gradle. Linux needs enabled read leases on that volume;
users may select a supported volume with an absolute `TMPDIR`. Relative values
can resolve differently in a private checkout. This explicit prerequisite
does not skip a failed native check or make timestamp comparisons sufficient.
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
Pull request CI also has Linux and Windows merge-integration jobs
after both exact-head builds succeed. They authenticate the Actions `GITHUB_SHA`
merge commit, its exact checkout, ordered event base and head parents, and all
three trees. The webhook's optional `merge_commit_sha` is recorded separately;
its asynchronous mergeability metadata does not select this run's source. A
later REST mergeability observation cannot replace that execution identity.
An equal merge/head tree
reuses only the successful head builds in the same workflow; a different tree
requires a complete merged-source validation and its own matching receipt.
The merge runtime setup retains the head job's Java 8 environment export where
required. A verified differing-tree JAR has a separate success-gated upload;
always-enabled diagnostics retain reports, test results and the receipt but no
JAR. Head uploads use `head-mod-<OS>-<attempt>` and merge uploads have separate
names. These names distinguish head evidence from tested merge output and preserve
the actual run attempt on retries.
These jobs do not configure protected-branch required-check rules or integrate
any branch. Same-account transient source or verifier modification remains
outside the independent-attestation claim.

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
An exact terminal record of completed raw-output promotion can clear the inherited
absence restriction only after the same committed bundle verifies. A timeout after validated-bundle
commit is a bookkeeping warning. Eligible cleanup continues while unresolved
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
a new preview or stop cannot overwrite that journal until required repair
succeeds. Linked or escaping recovery paths remain refused. Initial attempt
metadata is staged before its managed recovery directory becomes visible.
Retention first renames old
recovery, preview and bundle directories into a retired staging namespace;
interrupted deletion is reclaimed before the next operation.

On Linux, each runtime is owned by a child-subreaper guardian. Orphaned
descendants, including separate sessions and nested guardians, are adopted,
stopped and reaped before completed cleanup is published or acknowledged. A
cleanup sweep deadline retains guardian custody and triggers another cleanup
attempt. The caller's bounded wait can fail while that surviving owner continues;
no receipt exists until cleanup is proved. The first reaped worker result is
retained across retries, and its remembered numeric PID is never signalled after
reaping. The expired deadline still fails that invocation even if later cleanup
permits exact recovery. After the worker inherits its own capture descriptors,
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
disposition discards child exit status. Journaled local-build steps additionally
publish a cleanup receipt before acknowledging completion. Every standalone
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
fallback). `MIXIN_RUNTIME_JAVA_HOME` is the per-fixture runtime selection passed by
the matrix; it does not replace the compiler pin. Relative tool paths are bound
to the original checkout before entering the private tree. Command-line init
scripts are refused during validation; external Gradle user-home initialization
still follows Gradle behavior and remains outside the captured source claim.

Retention keeps at most three recovery attempts and three validated bundles,
while protecting the active attempt and last successful bundle. Workspaces and
their recovery metadata are pruned as one unit. Older unprotected entries can be
pruned to meet the 2 GiB history budget. If protected history alone exceeds that
budget, a new build is refused until it is archived. This is bounded local
recovery storage rather than permanent evidence retention.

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
