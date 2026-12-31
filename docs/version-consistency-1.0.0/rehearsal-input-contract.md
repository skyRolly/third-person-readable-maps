# Candidate rehearsal evidence and offline replay

The November 22, 2026 rehearsal retains its original index and artifacts.
Verify that record against the archived coordinator source from
`2abc17ccc0761e363ce66411b28671a2112d558b`.

```sh
python scripts/validate_historical_rehearsal.py
python scripts/validate_current_evidence.py --require-complete
```

These commands check distinct claims. The second command returns 2 for an
inconsistent observed selection or 1 when required current observations are
pending. Keep the historical records and their digests when the current
selection changes. An archival integrity result provides no current-source
validation.

## Integrated maintenance pushes (input version 3)

Use this format only for a complete set of integrated maintenance pushes.
It does not promote a bounded maintenance run, a PR run or an earlier
checkout into a product push. Keep version 2 inputs for historical replay.
The output record still uses schema 2. Its input hash binds the input schema.

Use the same repository, candidate-only scope, 13 groups, 48 versions,
coordinator Git objects and job files described below. Set the input
schema to 3 and include `hosted_record`, the committed path under
`docs/version-consistency-1.0.0/current-validation/<checkpoint>/hosted.json`.
Add that record and `docs/version-consistency-1.0.0/current-heads.json`
to the coordinator file inventory. Both must match the coordinator tree.

- Each product uses `refs/heads/mc/<group>` and null `pull_request` and
  `integration` fields. Retain the merge commit and reviewed PR head
  objects. The ordered parents must be the previous selected head and
  the reviewed PR head. The reviewed and integrated trees must match.
- For each group, record GitHub's workflow-level `status` and `conclusion`
  from `GET /repos/{owner}/{repo}/actions/runs/{run_id}/attempts/{run_attempt}`
  alongside that exact `run_id` and `run_attempt`. Require `completed` and
  `success`. Two green builds cannot override a failed dependency graph
  job. Do not substitute the latest attempt or combine attempts.
- Use `integrated-push` jobs for Linux and Windows from that same successful
  push attempt. Both need wrapper and complete version checks. Retain both
  original archives with their single `selected-artifact.jar` and both
  committed private validation receipts. Match job, attempt, archive, JAR,
  report and receipt identities to the hosted record.
- Use the receipt's own source manifest hash for the receipt field. The
  checkout verifier's event manifest is a different document. Keep the
  executable flags observed on each host and compare source file digests
  and JAR bytes across platforms. Preserve unconfirmed cleanup.
- For input schema 3, the generated candidate plan pins each group's
  verified JAR SHA-256. Assembly checks the staged JAR against that pin
  before copying it. A different JAR cannot produce a completion record.
  Historical schema 2 plans keep their original fields.

The [December 27 attempt record](current-validation/push-attempts-2026-12-27/hosted.json)
preserves the earlier observations and adds the exact attempt results.
Only 12 groups in that checkpoint used full push CI. Its bounded 26.3
attempt still does not qualify. Use the [successor record](current-validation/full-push-26-3/hosted.json)
for the 13 integrated push attempts after the owner merged PR 211.
Recheck the live sources before using these inputs.

Checking the inputs alone cannot establish a completed rehearsal. Follow
Issues #45 and #46 and the owner policy before running a current rehearsal.
Source integration, deployment approval and release authorization stay
separate.

## Version 2 input package

Provide a dedicated directory with an independently checked SHA-256 for
`inputs.json`. Build the package from retained, exact GitHub job records,
their log excerpts, and original downloadable bytes. Verify the observations
and their attribution before pinning the package. The input pin binds the
observations to bytes. It does not confer independent review or security,
game, owner, or publication acceptance.

The manifest identifies the repository, coordinated version, candidate-only
scope, coordinator commit/tree, all required coordinator file digests, and the
13 configured product groups and 48 explicit versions. Supply the coordinator
commit and directory tree objects in `objects/<sha>.commit` and
`objects/<sha>.tree`. The tool verifies the code blobs against those tree
objects and the executing checkout before it runs.

Each product row supplies its ref, commit, tree, explicit versions, and
separate Linux and Windows build records. Include exact product commit bytes
and, for the ten PR groups, the actual PR merge checkout and base commit
objects. Record the event's supplementary `merge_commit_sha` as reported.
The run uses the actual checked-out merge commit, its ordered event parents,
and tree equality with the verified product head. An earlier successful
platform build may be reused by an integration retry in the same run.
Preserve the actual job attempts and successful exact-head result. This
version accepts only a verified head-tree-equivalent integration. A distinct
merge tree requires a separate contract and evidence for its own build.

Each job record gives its role, platform, event/ref, run, attempt, job ID,
conclusion, head, checked-out commit/tree, covered API versions, wrapper
status, artifact and receipt identities, and any observed cleanup status.
Retain the independent job evidence as `jobs/<job-id>.json` with the job URL,
recorded fields, source identity, and the relevant original log excerpts. A
PR integration job may identify a successful exact-head build and its result
without claiming the head JAR as a merge artifact. For a maintenance push
keep the push event and target ref. Do not substitute it for a PR check.

Supply unmodified ZIPs as `artifacts/<artifact-id>.zip`. Legacy product-head
ZIPs contain the genuine root-level `selected-artifact.jar` export.
Maintenance pushes use the canonical root-level filename, except for the
26.3 diagnostics archive. That archive has a fixed member inventory and
exactly one JAR at
`built-jars/third-person-readable-maps-1.0.0-mc26.3.jar` for release version
1.0.0. Its job report, source inventories, and phase logs must agree.
Preserve verified ZIP and JAR hashes separately. Each product-head receipt
must be supplied as `receipts/<job-id>.json` and tied to the actual export
operation and its single JAR. Maintenance push profiles that did not publish
private build receipts explicitly record that status. An unconfirmed export
cleanup stays unconfirmed.

## Run the replay

Offline assembly can run while a dependency review is open. It reads
previously built inputs and grants no write or release authority. All
release checks still apply before production builds and writes. Keep a
pending result if the source, inputs or outputs cannot be verified.

Check the selected product refs read-only before collecting a current
candidate record. Record the exact products checked. The runner uses only
local Git and files and never invokes Gradle or a hosted job. Run it on the
exact coordinator checkout recorded in the input manifest. The output parent
must exist and the output directory must be new, outside both the checkout
and the input directory.

```sh
python scripts/run_candidate_rehearsal.py \
  --input-dir /absolute/retained-inputs \
  --input-sha256 REVIEWED_MANIFEST_SHA256 \
  --output-dir /absolute/new-rehearsal-output
```

The tool copies checked input bytes, collects candidate JARs, and writes the
candidate plan, manifest, checksums, and a bound execution summary.
`record.json` is written last. Preserve a failed output as failure evidence
and use a new directory for retry. Check the remote refs again before
recommending a current observation. A stale product record continues to
refer to its original source.

A separately reviewed candidate selection can reference a completed replay
using `state: observed`, `record`, `record_sha256`, and `input_sha256`. The
current validator reopens the checked archives and receipts, compares the
candidate plan, manifest, checksums, and outputs, and compares the evidence
to the selected current product sources and build hashes. The release gates
remain independent and require exact-source security, operational, runtime,
and owner evidence.

## Byte-exact retention

To retain a replay without loose binaries, leave `record.json` at the
selected path and store **all other output files** alongside it in
`payload.zip`. Use their original relative POSIX paths, regular files only,
without directory entries. Set `payload_sha256` on the selection to the
SHA-256 of the ZIP. The existing input and record pins remain required.
The archive and its expanded contents must each fit the 50,000,000 byte
verification limit.

The validator reads the package in memory. Every member must be used.
Missing files cannot fall back to loose copies. Source files are read
from the checkout and verified against the retained Git objects, never
imported from the archive. The original uncompressed layout remains valid.

The mod JAR contains only the client metadata, license, manifest, registered
Mixins and reviewed map helpers for its adapter. Extra libraries, manifest
class paths and additional declared dependencies require a separate change
to the packaging contract. This boundary does not clear any dependency
provided by the game or build tools.
