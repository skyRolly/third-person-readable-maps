# Round10 source and evidence registration

The [source registry](review-followup-round10-utc.json) identifies thirteen
unmerged proposal sources and 48 declared Minecraft versions. Its publication
record retains the actual nonforce ref updates, predecessor PR observations,
raw Git commit bytes, source trees and branch identities. The implementation
coordinator used for graph verification and registration is
`d3e383ef148f619892f4143e72e7e8b89e5b2ae0`. The preserved product publication record names its
earlier publication implementation, `72488645533eca7f13e3dc0ae7f646259691134e`; later
coordinator repairs do not rewrite that original observation.

The registry's top-level `observed_at_utc` records source publication at
`2026-12-08T18:35:09.563Z`. The [platform validation summary](review-followup-round10-validation.json)
records its later observation at `2026-12-08T19:59:11.666279Z`. Its entries
retain each job's own execution and capture times.

## Preserved history and complete verifier contract

Round9 registries, publication records, retained archives, ancestry proofs and
validation observations keep their original bytes. Round10 records every
intervening single-parent successor edge from those retained sources. The ten
candidate ancestry proofs retain all earlier raw commit witnesses. Three
separate maintenance witnesses preserve their proposal histories without
changing the active integrated maintenance branches.

Verifier contract revision 10 retains every one of revision 9's 75 paths. It
changes the selected immutable source and file digests; no verifier path or
namespace adapter is removed. The separate shared inventory authenticates 58
canonical paths across all thirteen sources and retains each applicable
namespace adapter and compilation target.

Exact Round9 copies of mutable selection inputs remain under `tests/fixtures`.
Historical replay tests read those frozen inputs. Live source selection,
monitoring lifecycle, stale-source rejection and disabled submission policy
checks still read the actual production configuration.

## Retained dependency graph observations

The [graph report](dependency-evidence/review-followup-round10-source-and-inventory.json)
binds each current source to its actual successful dependency job, run attempt,
downloaded ZIP, exact snapshot bytes and checked export observation. The
complete manifest inventories must equal the previously reviewed allowlists.
No dependency inventory is widened by a source-head update.

The [archive manifest](dependency-evidence/round10-retained-graph-observations.json)
maps each original capture path to a member of the
[retained ZIP](dependency-evidence/round10-retained-graph-observations.zip).
Absolute capture paths inside the report are retained identifiers; replay
reads their bound archive members and does not require the original capture
workspace. ZIP bytes, member sets, CRCs, lengths and SHA256 values are checked.
Raw API responses, decoded log responses, source-manifest bytes, snapshot bytes
and verification tool sources remain independently retrievable.

Source manifests are reconstructed from authenticated Git objects using only
the producer's permitted checkout conversions. Their complete canonical bytes
must reproduce the actual job log digest. The full path/mode/blob mapping also
reconstructs the selected Git tree. Final PR and workflow-run observations are
ordered after the dependency job completes; a changed source or run attempt is
rejected.

Replay compares the report's request and response times with the retained API
wrappers and matches the normalized job log bytes to the decoded original
response. It also compares the replayed inventory with the live policy pin
when that policy still selects the same registered source.

Run the replay controls from the repository root:

```sh
python -m unittest discover -s tests -p 'test_review_followup_round10*.py' -v
python -m unittest discover -s tests -p 'test_round10_retained_platforms.py' -v
```

## Independent acceptance remains separate

A dependency graph observation is not a fresh advisory query, product build,
game acceptance, or independent review. Build, static, runtime-matrix and merge
observations have separate source-bound registry entries when available.
Security treatment, risk acceptance, rehearsal, independent game acceptance
and independent review remain separate gates.

The submission workflow's literal false guard and both disabled policy flags
remain unchanged. Push enrollment remains empty. No merge, release, dependency
submission, protected-base change or risk acceptance is authorized by this
registration. Same-account producers can still modify their tools or outputs;
matching source boundaries and export bytes do not establish an independent
producer or uploader trust boundary. Final API observations are not an atomic
transaction with a later GitHub operation.

## Source-bound hosted technical observations

The [validation summary](review-followup-round10-validation.json) is reproduced
by the unchanged platform verifier from the original retained report, public
API responses, actual job logs, exact artifact ZIPs, receipts and Git witnesses.
It records 26 head platform jobs, 26 separate merge integration jobs and 13
native Windows executions across the thirteen selected source commits.
Merge tree equivalence is recorded as such; it does not claim another complete
build or another native Windows execution. Archive packaging times do not
represent execution times.

The [platform archive index](dependency-evidence/round10-retained-platform-observations.json)
binds every retained member and its original capture-path alias. Repository
replay checks the full archive, source trees, registered PR/run associations,
actual job attempts, phase markers, runtime terminal results, JAR and receipt
bindings, and positive reports. Changed derived labels cannot replace those
observations. Security, rehearsal, game acceptance and independent review
remain separate pending gates.

The validation summary also preserves each actual head job's final artifact
export observation once. Any retained staging file or cleanup uncertainty is
reported with its original source, job, log location and export bytes.
Successful JAR publication does not establish cleanup completion or authorize
an ordinary retry into the public output namespace.
