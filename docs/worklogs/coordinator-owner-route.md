# Coordinator owner review route

PR #91 public server state uses head `07d61cd9014ceb8155a55abe8e8baa21b2c052c3`
and base `589f313fde7266a093acde39c63e3a3287237445`. Its archived PR checkout
`bf84b473c6b6b89bb504adbe3697889c1ae6d29a` has those ordered parents and
the public head tree. The private source for this proposal descends from
`b93ce40f313b938c4fc0efe0f8db85aba061d179`. Review the exact route bundle and
the accompanying source manifest for the resulting candidate identity.

This route is a separate offline owner operation. Repository workflows,
checks, rules, deployment settings and writer policy are outside it. Native
results from this route are ordinary evidence with no publication authority.

## Operating steps

1. Retrieve and verify the authenticated local bundles and actual current PR
   head and base. Select an exact candidate commit and tree for inspection.
   Recheck the cumulative PR path changes and the GitHub event filters on
   both the candidate and default branch. Refresh the proposal when any
   source or effective route changes.
2. Provision fresh native Linux and Windows machines controlled by the owner.
   Load the route runner from the authenticated reviewed bundle first and
   compare its bytes independently to the candidate's runner. Use trusted
   Python and Git outside the checkout. The runner requires the three
   reviewed route additions above the authenticated predecessor, with
   identical inherited paths and actual reviewed test/runner bytes. A new
   inherited source change requires a separate route review. Use the
   expected CI interpreter for comparisons that claim interpreter coverage.
   Record the actual image,
   executables and their checksums from an independent host source. Remove
   network and service credentials from the execution environment and deny
   egress at the runner boundary. The script uses a small process environment
   for ordinary commands. It does not provision an OS sandbox.
3. Materialize fresh detached sources with exact Git blob bytes and no extra
   files. The inherited tree has six pairs of historical log names that
   differ only in letter case. Use a case-sensitive Windows source directory
   or volume, verify that both entries of every pair exist by exact directory
   entry spelling, and turn off Git line-ending conversion in the isolated
   store before materialization. Preserve the distinct historical paths.
   The observer verifies exact directory spellings and Git blob bytes.
   Expose the source files and Git metadata on a read-only volume to the observation
   process. In particular, the POSIX hard-death fixtures intentionally spawn
   fresh Python subprocesses with an empty environment. A read-only source
   directory prevents those children from leaving import caches. Writable
   temporary paths and observation outputs remain outside the checkout.
   For a push-source observation, check out the candidate itself. For
   a PR-source witness, verify `BASE` is an ancestor of `CANDIDATE` and use
   the candidate tree with two ordered parents, exact `BASE` then exact
   `CANDIDATE`. A local `git commit-tree` witness in the isolated object store
   can model that source without applying a branch integration. Verify the
   generated object and parents before checking it out. This models the
   expected content when the base remains ancestral. Actual future GitHub
   checkout identities must be read independently.
4. On each native system run the command below once for each source mode,
   with a new output directory outside the checkout. Add the matching event
   `push-head` or `pr-merge-witness`. Capture the native host/run identity
   separately. Preserve any failure and skip. A timeout terminates and reaps
   the direct CLI child. Confirm descendant cleanup through the host's
   ordinary workspace supervision before retaining any completion claim.

```text
python -B scripts/run_coordinator_owner_route.py --repo WORKTREE --candidate FULL_SHA run --event push-head --output NEW_DIRECTORY
python -B scripts/run_coordinator_owner_route.py --repo PR_WITNESS_WORKTREE --candidate FULL_SHA run --event pr-merge-witness --output NEW_DIRECTORY
```

5. Archive each exact `receipt.json`, command log and project import list.
   Keep the actual checkout and object witnesses, host identity, runner
   configuration, executable digests, attempt identities and this source
   plan together. Independently inspect the artifacts for scope and protected
   content before transfer. The ordinary collector checks every tracked file
   against its Git blob both before and after execution. The child Python
   process starts isolated without site packages or bytecode writes and
   records the tracked project source files it actually loaded. The receipt
   also keeps script entrypoint identity, logged outcomes and detected skips.
   It requires machine and interpreter metadata, executable digest
   declarations and UTC command intervals in execution order. It validates
   that metadata for consistency. Verify actual tool and host provenance
   separately.
6. Replay the consistency check against a fresh exact candidate or its
   head-equivalent witness. Supply the received artifacts for both host and
   source modes. A missing or failed observation remains visible. Read back
   actual host identity and evidence origin independently. A coherent local
   receipt can only demonstrate the supplied bytes and their consistency.

```text
python -B scripts/run_coordinator_owner_route.py --repo WORKTREE --candidate FULL_SHA compare LINUX_PUSH/receipt.json LINUX_PR/receipt.json WINDOWS_PUSH/receipt.json WINDOWS_PR/receipt.json
```

## Existing job contracts and remaining evidence

| Existing contract | Prepared ordinary observation | Evidence still needed |
| --- | --- | --- |
| `Validate coordination` | Exact local source, safe release/evidence subset, retained workflow identity and order validation | Full applicable safe release controls, live evidence and verifier-copy checks, ordered monitoring ancestry, workflow syntax, and exact remote maintenance review. Inspect any broader suite before authorization. |
| `Validate live release prerequisites` | Source binding and preserved authorization code | A current exact live maintenance source version and required verifier check on the effective release-coordination route. |
| `Verify reachability experiments` on Linux and Windows | Static retained Issue #45 identity validation and original workflow contract tests | Separately reviewed advisory and loaded class/JAR origin evidence, effective configuration, ordinary mitigation behavior on both OSes, and kept artifact/failure coverage. The original vulnerable behavior is outside the route. |
| `Verify Gradle credential guard` on Linux and Windows | Tracked workflow and policy bytes, ordinary receipt/durability controls on Linux, and isolated owner-route command environment | Independently verified tool and execution boundaries for actual Gradle, including read-only inputs, checkout credential retirement before execution, no writer privileges, exact JDK 21/25 compiled diagnostic identity, and real platform interpreter handoff. Existing credential exercises are outside the route. |
| `Compare compiled diagnostic identities` | Original attempt-bound job evidence retained on the public head | Authentic fresh identity reports from both native OSes for both JDK majors, with authenticated producer/attempt and a full matrix comparison. |
| `Probe exact Mojang runtimes` on Linux and Windows | Retained dataset integrity and explicit script/workflow identity only | Exact Mojang selected JDK/loaded origins and ordinary behavior evidence using reviewed safe inputs. Source-specific remediation and Issue #45 acceptance are separate. |
| `Validate evidence freshness reporting` | Selected evidence and lifecycle tests on both OSes | Exact current cross-branch verifier comparisons and actual platform-scoped status in the trusted route. |

The protected POSIX receipt, SQLite rollback and ordinary Linux supervisor
controls do not attest native Windows pipe/terminal recovery, persistent
process authority, allocated capacity or runtime isolation. An old pass, a
partial retry projection and a head-equivalent file cannot be reused as a new
native run. The public and failed historical receipts remain separate from
every observation produced here.

## Owner decision and readback

Review the effective routing on both push and PR updates, including inherited
default-branch workflow behavior and the cumulative path filters. Before an
authorized branch update, establish an equivalent safe hosted route and
verify what actually runs on both events and both required OSes. Retain the
meaning and original release-role status names of `Validate coordination`
and `Validate live release prerequisites`, as well as product branch build
checks. Preserve failed, cancelled, skipped and unknown observations. A
proposed route or an independent runner output does not replace a required
hosted check or its genuine behavior evidence.

Independently read back effective workflow/event selection, runner scopes,
exact ref/checkout and ordered merge parents, permissions, persistence
settings, separate OS/attempt identities and artifact digests. Verify no
credentials were persisted or exposed by inspecting the configured authority
and phase boundaries rather than handling credential values. Hold the update
while any protected behavior cannot be established through safe evidence.
Recheck the exact public head and base again for any subsequent decision.

The owner-only integration policy and the independent deployment environment
approval remain in effect. The candidate-monitoring ancestry is a distinct
release control. The managed product-isolation and alert-continuity decision
covers 13 product groups and 48 versions and remains separate. The public
revision-10 gate covers 75 shared paths. The authenticated private product
proposal preserves those paths and adds a 76th path. Preserve both official
namespace adapters when coordinating an authorized transition. Existing
submission flags, empty enrollment and the literal inactive writer guard do
not change during this operation.
