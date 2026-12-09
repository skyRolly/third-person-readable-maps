# Coordinator publication review

PR #91 is held for owner inspection. The public head is
`07d61cd9014ceb8155a55abe8e8baa21b2c052c3` against main
`589f313fde7266a093acde39c63e3a3287237445`. The existing local repairs
start with `ab97e7c00fa1015dfafe7a440a990767d2c3b0d4`. The review packet
tool records the exact local candidate supplied at execution.

## Trigger and check scope

- The `CI` workflow starts automatically for pushes to `coordination/**`
  and PR updates to main. Its Ubuntu and Windows reachability jobs launch
  vulnerable-behavior experiments.
- The separate `Gradle credential guard regression` workflow starts on PR
  updates to main. It includes a synthetic-credential exercise and compiled
  diagnostic identity checks on Ubuntu and Windows. An update of the
  coordinator therefore needs safe treatment of both the push and PR events.
- The PR's cumulative diff matches the `Log4j runtime reachability` path
  filters. That workflow has separate Ubuntu and Windows runtime experiments.
- The owner-only integration policy requires manual owner inspection. Release
  authorization also verifies exact main push role checks `Validate coordination`
  and `Validate live release prerequisites`, and both platform build checks for
  product branch heads. Independent deployment approval, the Issue #45
  acceptance conditions, writer activation, and release gates remain distinct.
- GitHub-managed workflow `406179824` governs a different gate. The owner needs
  equivalent isolated dependency validation for product publication across all
  13 product groups and 48 declared versions. The coordinator packet does not
  establish that isolation or substitute for version-specific verification.

## Offline review evidence

Create the historical input from exact public GitHub workflow attempts and actual
job identities, with one `runs` entry per known workflow/event route. Each entry
records workflow path and identifier, event, run identifier, public `head_sha`,
actual `run_attempt`, status, conclusion and `jobs`. Each job records its actual
identifier, run, attempt, source, stage name and result. Bind the checkout SHA
and each retained wrapper and decoded log byte length and SHA-256 as
`retained_checkout_sha`, `retained_wrapper_bytes`, `retained_wrapper_sha256`,
`retained_log_bytes`, and `retained_log_sha256`. The top level records `schema` 1,
`repository`, `published_head`, `base`, and `runs`. Preserve the API and
retained-log provenance separately. An offline record supports review without
authenticating a GitHub session or recording a live execution.

From an inspected checkout with the public, local, and historical merge objects
available, run the read-only preflight with the exact candidate and evidence
paths as arguments.

```sh
python3 -B scripts/prepare_coordinator_publication_review.py \
  --repo REPOSITORY --candidate FULL_LOCAL_SHA --historical-ci RECORD.json \
  --retained-logs DIRECTORY
```

This preflight reads Git objects and JSON, never fetches, and fails if source,
workflow or actual job/checkout identities differ. It checks the actual private
retained `<job-id>.json` wrappers and decoded log bytes without printing their
content. A success exit means the
metadata is internally consistent. The result intentionally says
`publication_ready: false`. Exact-source historical jobs belong to `07d61cd9`.
Refresh the source and route analysis when the public head or base changes, or
when workflow definitions change. Preserve the failed `db862062` push run
`48192650967`, attempt 1, separately from the successful historical matrix.

The ordinary local suite can verify retained advisory artifact and source
bindings, coverage, static workflow contracts, SQLite capacity, receipt I/O,
Git identity, and the Linux supervisor's terminal staging using synthetic data.
Select inspected tests and the static Issue #45 evidence validator explicitly.
Do not invoke an entire workflow to obtain these checks. A fresh successful
static replay does not establish runtime behavior on a changed binary, JVM,
platform or repository source. Mocked receipt and process-lifecycle tests do
not establish physical storage, native Windows behavior, or deployment success.

## Owner decision inputs

Before any branch update, the owner needs a safe route for every applicable push
and PR workflow. Review an exact route configuration with these obligations:

1. Keep the source and checkout witness, both OS records and their distinct
   results, attempt and failure attribution, and retained-artifact integrity.
2. Preserve the existing main role checks, monitoring ancestry, maintenance
   verification, independent release approval, and fail-closed security
   disposition. Static diagnostics alone do not satisfy these separate gates.
3. Review whether independent current advisory evidence, authentic patched
   library identities and static classpath provenance, and normal-input behavior
   on both OSes satisfy each safety objective formerly covered by the legacy
   programs. Affected inputs with insufficient proof remain pending. Retained
   historical behavioral observations stay source-bound.
4. Require platform-specific dependency isolation evidence from an independent
   trusted source. Inspect workflow permissions and execution-order metadata
   without credential-value access or credential testing. Keep the proposed
   privileged writer disabled and enrollment unchanged.
5. Review exact public base/head and candidate tree after any configuration
   decision. Record the effective event routes and confirm every prerequisite
   before authorizing any expected-head update. A skipped job, stale historical
   result, or modeled equivalent is insufficient.

No automatic route has been changed by this proposal. The disclosed proof gaps
keep the coordinator update pending until the owner makes and verifies that
decision.
