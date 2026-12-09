# Independent read-only graph consumer

`scripts/verify_independent_graph.py` is a standalone validation entry point
for an independently administered consumer. Use it only on a fresh worker
with an owner-controlled Python installation, executable, input bundle,
approval source, API credential and evidence destination. The candidate
account must have no access to this worker, its configuration or its outputs.
The worker needs no candidate checkout, Gradle installation, producer cache or
shared filesystem. These are deployment requirements. The proposal does not
install the worker or change the existing workflow, policy or writer gates.

The consumer owner selects one successfully completed product PR run and
approves the exact verifier commit and tree from a separately reviewed source.
The owner also selects the graph ZIP and its JSON member at their exact bytes.
Use the owner-controlled channel to deliver the SHA-256 of the approval file.
The digest printed by a producer or stored alongside an untrusted approval is
not an approval anchor. Keep the approved verifier script and both JSON inputs
at their exact Git-relative paths in the owner-managed bundle. This bootstrap
supports a self-contained verifier module and refuses an unapproved input set.
Adding a local dependency to the module requires an explicit new closure policy.

Use the following approval fields. SHA-256 values use lowercase hex without a
prefix. Commit and tree values are full lowercase 40-character Git identities.

| Field | Required value |
| --- | --- |
| `schema`, `repository`, `repository_id` | `1`, `skyRolly/third-person-readable-maps`, `1444647729` |
| `verifier_commit`, `verifier_tree` | Independently selected consumer revision and its tree |
| `assets` | Map from `scripts/submit_dependency_snapshot.py`, `docs/dependency-submission-policy.json` and the verifier's exact `docs/review-followup-roundN-utc.json` to `{ "bytes": n, "sha256": "..." }` entries |
| `source` | `pr`, `branch`, `sha`, `tree`, `base_branch`, `base_sha` |
| `graph` | `run_id`, `run_attempt`, `run_started_at` (UTC), `job_id`, `artifact_id`, `artifact_bytes`, `artifact_sha256`, `snapshot_bytes`, `snapshot_sha256` |

Have the owner-controlled runtime inject a read-only credential for the fixed
GitHub repository as `GH_TOKEN`. The bootstrap reads this environment variable
directly. `GITHUB_TOKEN` and credentials stored only in a credential manager do
not supply it. Reading repository contents, pull requests and Actions data
suffices. The API client has no submission authority. Run the installed
bootstrap through isolated Python and capture its standard output in a new
owner-controlled evidence location. No receipt is emitted on validation failure.

```sh
python3 -I -S /owner/bin/verify_independent_graph.py \
  --approval /owner/approvals/graph.json \
  --approval-sha256 APPROVED_SHA256 \
  --bundle /owner/bundles/approved-coordinator
```

The bootstrap authenticates the verifier commit, tree and three Git blobs
through the fixed API origin before executing even the approved module. It
hashes, validates and uses the captured buffers. A later rewrite of a bundle
path cannot change the executable or parsed input for that invocation. The
graph verifier selects the actual successful job in the approved run attempt,
requires the live PR and run PR association to match both source and base,
and validates the authenticated artifact ID, archive length and digest. It
validates the JSON member length and digest against the independent approval
and the producer export witness, with no extraction or artifact execution.
The complete inventory must match the trusted source policy. It reads the
live PR and then the run again immediately before reporting successful
technical validation. This is an observation, not an atomic GitHub transaction.

The result authenticates observed run metadata and downloaded bytes. The
producer accounts still control what they build, what they report and what they
upload. The GitHub artifact link identifies a run, while the selected job
interval and checked-export log corroborate the approved artifact. Those
observations do not prove exclusive upload authority or that a dishonest
producer supplied a complete inventory. This entry point is limited to graph
data. Existing downloaded JAR and receipt verification remains required. An
owner deployment, hosted verification of its account boundaries, approved
inventory coverage, installed-runtime security treatment and independent
release review remain separate.

The focused test suite replays all thirteen retained Round10 graph responses
and original archives through a local API adapter. Its verifier Git metadata
and owner approval are synthetic controls, so the replay supplies no new
hosted deployment evidence. The controls reject an unapproved file or commit,
producer substitutions, reruns, outdated bases, and ZIP, member or export
mismatches. They verify that a post-capture rewrite cannot change the loaded
verifier and that the CLI refuses an invalid approval before API access.

```sh
python3 -m unittest discover -s tests -p test_independent_graph.py -v
```
