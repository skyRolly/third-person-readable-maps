# Dependency monitoring and coverage

## Maintenance coverage for all 13 groups

The [January 1 maintenance audit](version-consistency-1.0.0/current-validation/maintenance-audit-2027-01-01/README.md)
covered all 48 selected versions in one run. It verifies the handoff of the
ten transition monitors to the scheduled maintenance matrix. The separate
candidate selector now has no active groups. Its workflow and historical
source records remain in place.

All 13 dependency jobs failed on known findings. The [native transport
review](version-consistency-1.0.0/current-validation/native-transport-review-2027-01-01/README.md)
retained 341 failures and 149 warnings. The subsequent
[publisher comparison](version-consistency-1.0.0/current-validation/publisher-adoption-2027-01-01/README.md)
retained 318 failures and 172 warnings. The [embedded component audit](version-consistency-1.0.0/current-validation/aggregate-audit-2027-01-01/README.md)
added 296 blocking keys. The subsequent
[encoder review](version-consistency-1.0.0/current-validation/codec-review-2027-01-01/README.md)
excludes three matches for the older decoder-only component. All 786
occurrences remain visible, with 611 blocking, 172 upstream warnings
and three source-specific non-applicability decisions.
The [HTTP format review](version-consistency-1.0.0/current-validation/http-codec-review-2027-01-01/README.md)
then established that the 4.1.25.Final HTTP and HTTP/2 handlers do not
support any format required by one advisory. Six additional records are
inapplicable in that precise selection. The other 605 blocking keys still
require action across all 13 groups.

The [subnet filter review](version-consistency-1.0.0/current-validation/subnet-review-2027-01-01/README.md)
compares the rule methods across both aggregate releases. The earlier
distribution lacks the comparison API. Three of the 16 occurrences of
GHSA-3qp7-7mw8-wx86 are inapplicable. The remaining 13 for this advisory
stay blocked, along with 589 other matches.

The [buffer assembly review](version-consistency-1.0.0/current-validation/hello-review-2027-01-01/README.md)
limits three advisories to implementations that contain the relevant
feature. Preserve the four separate fallback findings for the embedded
components. All 13 groups still have blocking matches.

The [optional provider review](version-consistency-1.0.0/current-validation/codec-provider-review-2027-01-01/README.md)
covers only three stock runtime inventories. Recheck any change in
providers, launcher inputs or distribution before carrying it forward.

The [legacy XML review](version-consistency-1.0.0/current-validation/legacy-xml-review-2027-01-02/README.md)
covers a separate aggregate with both Gradle and game scopes. It requires
the complete set of build and launcher inputs. A change to the inventory
or the pinned source requires a fresh decision.

The [native engine review](version-consistency-1.0.0/current-validation/tls-engine-review-2027-01-02/README.md)
covers only the stock builds and publisher inputs. Recheck both engine
implementations and optional bridges whenever a provider or JVM changes.

The [LZ4 provider review](version-consistency-1.0.0/current-validation/lz4-provider-review-2027-01-02/README.md)
pairs the actual decoder with the required external implementation in
each runtime and build. Check the unrelocated names on both platforms
before applying any scope-specific decision.

The maintenance workflow runs up to three group jobs at once to limit
concurrent repository requests during graph resolution. It still refreshes
all dependencies for each of the 13 groups. A download failure before OSV
leaves that group's query incomplete. Keep the failed attempt and any tool
report. A retry after a confirmed transient error has its own job and
attempt identity. Do not report inherited jobs as fresh executions.

The [launcher origin diagnostic](../diagnostics/launcher-origins/README.md)
measures the class sources in a bounded Java loader on the publisher's
Linux and Windows runtimes. It uses the selected product records and does
not run game code. Release still requires reviewed dependency outcomes and
the separate production security observations.

## Fabric mapping coverage

Maintenance audits and proposal scans query each Fabric intermediary
version used by the product API verifier. The target must already
appear at the correct version in the Gradle snapshot. The audit adds
only missing package URLs for other supported games to the same OSV
query. Products with official names have no intermediary supplement.

For the January 1, 2027 selection this covers 43 games with mappings.
Eleven coordinates already appear in Gradle. The other 32 span nine
multi-version groups. The five games using official names are unchanged.
Compare the selected version and loader with the libraries listed by
`https://meta.fabricmc.net/v2/versions/loader/{minecraft}/{loader}/profile/json`.
The mapping is data. No installation or code execution is inferred.

The [first expanded scan](version-consistency-1.0.0/current-validation/mapping-coverage-2027-01-01/README.md)
queried all 32 missing coordinates. No new match was reported. The nine
changed groups selected those original reports at that transition.
Three later selections extend the same mapping coverage with embedded
Netty modules. All 318 earlier failures remain.

The report keeps these scopes under `additional_intermediary`, separate
from the original Gradle and Mojang inventories and their ledger digest.
A new finding names its `intermediary/<version>` scope and fails the job.
Record that exact scope alone on the ledger finding for
`pkg:maven/net.fabricmc/intermediary@<version>`. Only a supported,
non-target game in an intermediary group can use it. Keep the baseline
inventory unchanged. A pending review still blocks, and a move into
Gradle or a launcher scope requires review again.
The follow-up validator derives the same selection from the release
configuration. It refuses a clean report missing required mappings and
preserves earlier failures with their original scope. No previous report
gains credit for a query it did not perform. A later review of an
unqueried mapping cannot add a disappearance to such a failure. Replay
still validates the full ledger and must reproduce a blocking result
from the packages actually covered.

## Netty aggregate coverage

For 19 selected games the launcher supplies a single netty-all JAR.
OSV indexes many advisories by component. Maintenance, proposal and
candidate scans now query the aggregate and all [verified embedded
modules](version-consistency-1.0.0/current-validation/netty-coverage-2027-01-01/README.md).
An unrecognized aggregate version or a changed launcher artifact needs
a new comparison. The scanner does not infer contents from a version
range. The Gradle snapshot identifies Maven coordinates only.

The optional report field `embedded_netty` records separate
`netty-all/<version>/<original scope>` lists. A ledger record must
name the exact module at that version and every applicable scope.
A direct dependency can coexist with an embedded one. Both origins
are retained even when the OSV query is deduplicated. A direct-library
publisher comparison does not clear a bundled copy. New or changed
findings remain blocking. A clean follow-up must include all selected
components. Older failed reports retain their original coverage and
cannot establish that an unqueried module finding disappeared.

## Earlier owner-integrated maintenance transition

The [distance correction](version-consistency-1.0.0/current-validation/legacy-map-backing/README.md)
updates the ten transition monitors to the owner merges of #233 through #242.
The separate read-only inventory jobs bind each maintenance commit to its
push dependency graph. They neither submit snapshots nor run advisory scans.
Keep all ten monitors active until the authoritative replacement is verified.

The 1.21.11 and 26.1 through 26.2 inventories follow #244 and #245.
The [December 29 product record](version-consistency-1.0.0/current-validation/map-backing-2026-12-29/README.md)
still supplies the 26.3 inputs from #231 and preserves the predecessors
from #230 and #232. Each trusted submission receipt warns that the branch
is non-default. No receipt establishes advisory indexing.

All 13 groups still require independent advisory and Gradle tool review.
The previous reports remain tied to their own sources. A follow-up must
cover all prior finding identities, including any reviewed disappearances,
and the exact new packages and launcher manifests.

The [Actions update](version-consistency-1.0.0/current-validation/integrated-actions-sync/integration.json)
follows the [first maintenance integration](version-consistency-1.0.0/current-validation/integrated-2026-12-26/integration.json).
Each of the thirteen selected merges has the previous maintenance tip as its
first parent and the reviewed update head as its second parent. The selection
and maintenance registry pin the merge commits.

The original candidate PR URLs and heads remain paired with the retained
advisory reports. Only `monitoring.source_sha` advances in those records.
The new review identity is recorded in `current-heads.json` under
`integrated_pr` and `integrated_pr_head`.
The ten former candidate audits remain active as `integrated-transition` with
exact `mc/*` source pins. The three existing authoritative audits are unchanged.
Dependabot maintenance targets follow the integrated registry. This is not a
promotion into release compatibility or the authoritative advisory ledger.

The Actions update directory preserves the four previous selection and
monitoring inputs byte for byte. The validator checks their pinned digests
and applies archived rehearsal evidence only to its original sources.
The [December 27 checkpoint](version-consistency-1.0.0/current-validation/owner-integrated-2026-12-27/README.md)
records the integrated push artifacts and static coverage. The two historical monitoring
runs reported 385 transition and 105 authoritative failing matches.
The [26.3 full push](version-consistency-1.0.0/current-validation/full-push-26-3/README.md)
changes one source. Its predecessor audit remains historical. Neither the
successful graph job nor a submission receipt supplies that new audit. All 13 Gradle tool checks remain incomplete.
The credential assessment, independent security evidence, installed-client
acceptance and rehearsal are outstanding. Keep the current monitors active.

## Gradle environment checks

The coordinator's [initialization script](../.github/gradle/no-github-credentials.init.gradle)
matches the guard on all 13 selected maintenance sources. Both audit workflows
and the release build use it before Gradle evaluates project settings.
It rejects nonempty GitHub token variables under the six supported names,
including case variants. The read-only graph action can still pass an empty
token input. The regression uses fixed synthetic values and a disposable
project. It also checks that delaying rejection until project configuration
would be too late.

This guard cannot assess past credential exposure or isolate the filesystem
or network. The earlier audit runs used the original three-name guard.
Retain their original scope. Under the [owner decision of 2026-12-31 UTC](owner-only-integration-policy.md#release-authorization),
the historical Issue #45 account assessment is no longer required for release.
The assessment remains unverified. This decision changes no permissions and
does not clear any dependency finding or change the current guard.

## Earlier audit observations

The [2026-11-22 live audit follow-up](worklogs/issue-45-live-validation-2026-11-22.md) records new candidate and integrated runs separately, including the original workflow artifacts and a source, scope, advisory-fingerprint and alias comparison. It preserves the [2026-11-21 archive and worklist](worklogs/issue-45-security-followup-2026-11-21.md). The fresh reports retain 385 candidate and 105 integrated failing matches; no occurrence was cleared.

The [critical/high reachability follow-up](worklogs/issue-45-critical-reachability-2026-11-21.md) adds source-bound runtime observations without removing any finding. All 13 candidate and integrated source heads still match the finding index; their Gradle 9.9.2 Wrapper files passed hash checks against Gradle's published values. The ten open legacy PR heads also match their indexed source SHAs and their exact-head Linux, Windows, Wrapper, and packaged API checks passed. They remain blocked by unresolved findings. Candidate (385) and integrated (105) monitoring remain separate, and all 490 occurrences continue to fail.

## Bzip2 evidence verification scope

The [Bzip2 investigation](worklogs/issue-45-netty-bzip2-high-2026-11-22.md)
has three distinct verification levels:

1. The default `inspect_issue45_netty_bzip2_high.py` command checks the
   retained source-bound JSON, hashes, occurrence coverage and derived register.
2. `--verify-runtime-cache` also reinspects all 28 cached client and metadata
   pairs, seven codec JARs, the Fabric artifact and the 26.2 disassembly.
3. The hosted Linux/Windows workflow independently downloads the seven codecs
   and **only the 26.2 client**, verifies their bytes and regenerates that
   client's disassembly. It does not independently redownload the other 27
   clients or rescan their bytes.

The 28 client JARs total 783,312,335 bytes (about 747 MiB) before metadata,
codecs and Fabric. Redownloading them on both runners for every coordination PR
would add roughly 1.46 GiB per run, so the full cached reinspection is not part
of the routine hosted job. Its exact URLs and hashes remain in the
[client scan](dependency-evidence/issue45-netty-bzip2-high-2026-11-22/minecraft-client-scan.json),
[codec inventory](dependency-evidence/issue45-netty-bzip2-high-2026-11-22/codec-artifacts.json)
and [Fabric record](dependency-evidence/issue45-netty-bzip2-high-2026-11-22/fabric-loader-static-scan.json).
With those pinned artifacts already present locally, run:

```sh
python scripts/inspect_issue45_netty_bzip2_high.py --verify-runtime-cache \
  --runtime-cache /path/to/sha1-keyed-jars --manifest-cache /path/to/version-json \
  --fabric-jar /path/to/fabric-loader-0.20.1.jar --javap /path/to/jdk-21/bin/javap
```

The runtime cache holds each client and codec JAR under its SHA-1 filename; the
manifest cache holds each version metadata file as `<Minecraft-version>.json`.
The command verifies pinned sizes, SHA-1 and SHA-256 before comparing the scan.
Successful verification is not runtime reachability or release clearance.

The [2026-11-22 Jackson runtime follow-up](worklogs/issue-45-jackson-runtime-followup-2026-11-22.md) adds 21 source-bound High observations to the focused reachability set. It narrows specific first-party paths and records the unresolved Minecraft-managed Jackson and Log4j surfaces; all 44 focused High and 22 focused Critical occurrences remain release-blocking.

The [2026-11-22 Guava runtime follow-up](worklogs/issue-45-guava-runtime-followup-2026-11-22.md) adds 16 source-bound High observations across 13 groups and 48 Minecraft versions. The component probe reproduces affected deserialization allocation behavior and checks upstream-fixed Guava 33.7.2; official runtime scanning covers 48 clients and 655 libraries. The sampled vanilla packet paths do not use Java object deserialization, but supported modded runtime reachability remains unknown. All 60 focused High and 22 focused Critical occurrences remain release-blocking; the full 490 occurrence inventory is unchanged.

The [2026-11-22 LZ4 runtime follow-up](worklogs/issue-45-lz4-runtime-followup-2026-11-22.md) adds 11 source-bound High rows for `GHSA-cmp6-m4wj-q63q` and `GHSA-vqf4-7m7x-wgfc`; the already tracked `GHSA-mcr4-qmvw-px4g` evidence is also expanded. Across those overlapping advisories, exact scans cover 19 clients and eight source groups. Region-file decoding reaches `LZ4BlockInputStream` for a local world file; sampled vanilla network chunk packets use a separate path. The Linux/Windows reachability jobs passed on PR commit `a800917` (run [44977010612](https://github.com/skyRolly/third-person-readable-maps/actions/runs/44977010612)); this does not clear the findings. All 71 focused High and 22 focused Critical occurrences remain release-blocking. The full inventory is still 490 failing occurrences.

Verified on 2026-11-04 against the initial maintained heads recorded in the
[maintenance report](maintenance-2026-11-04.md). Proposed maintenance PRs do not
change dependency versions or build resolution. Their hosted results must be
assessed separately from the existing merged branches.

## Responsibilities

| Mechanism | Responsibility | Limit |
| --- | --- | --- |
| Gradle resolution | Resolve each maintenance build's actual configurations | Does not prove every installed-runtime or build-plugin dependency is represented |
| Maintenance CI snapshot job | Generate and retain a per-source dependency snapshot for 14 days; validate wrapper | `generate-and-upload` does not submit to GitHub; permissions are read-only |
| Weekly central audit | Independently resolve each current maintenance head, retain its snapshot for 14 days and full advisory report for 30 days | Scheduled workflow only runs once this proposal is integrated on main; no historical successful scheduled run is claimed |
| Runtime manifests | Hash-verify authoritative Mojang metadata for all six supported game versions and query each listed Maven package/version | Includes all platform variants conservatively; classifier normalization does not audit native binary internals or unknown/non-Maven advisories |
| Dependabot version updates | Weekly wrapper and Actions updates on each mc branch; Actions on main | Observed Gradle jobs discovered only the wrapper, not all pinned Loader/Loom/Minecraft properties |
| Dependency Graph / native alerts | Default-branch dependency indexing and GitHub security alerts | An SBOM or non-default snapshot upload does not establish current maintenance-commit indexing or equivalent non-default security updates |
| Advisory ledger | Individual applicability review, stable identities, scope fingerprints, review expiry and follow-up | Reviewed unresolved findings are not risk acceptance or release approval |

`main/.github/dependabot.yml` is authoritative. GitHub reads configuration from
the default branch; `target-branch` selects manifests and PR bases for **version**
updates. Security updates always use the default branch and do not inherit those
non-default target options. The seven existing entries provide Gradle and Actions
for each maintenance branch and Actions on main, without a Gradle entry on main.
The three branch-local copies supply no additional supported coverage and are
removed in the proposed maintenance PRs. Schedules, limits and security features
are not disabled.

References checked during this round: [Dependabot configuration location](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/manage-dependencies-security/configure-dependabot-security-updates),
[target-branch semantics](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference#target-branch-),
[Gradle snapshot generation versus submission](https://github.com/gradle/actions/blob/main/docs/dependency-submission.md),
and [managed submission](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/submit-dependencies-automatically).

## Per-branch monitoring matrix

PASS below refers only to the named mechanism. An expected audit failure caused
by unresolved advisories proves detection, not security clearance.

| Branch | Dependabot version updates | Dependency snapshots | GitHub graph submission | OSV scanning | Verified security coverage | Gaps |
| --- | --- | --- | --- | --- | --- | --- |
| mc/1.21.11 | Weekly configured; wrapper and Actions jobs succeeded at initial HEAD; no update needed | PASS: hosted run 41842279767 resolved, generated and retained artifact 13329208928; SHA/ref checked | Explicit CI does not submit; historical managed run succeeded; current indexed SHA UNVERIFIED | PASS detection: live proposed scanner, 86 Gradle packages and 53 runtime packages; 41 known unresolved matches, exit 1 | Version-level OSV coverage for represented packages; default-branch native alert details BLOCKED | Native binaries, omitted build-plugin dependencies, game reachability; current GitHub indexing unverified |
| mc/26.1-26.2 | Weekly configured; wrapper and Actions jobs succeeded at initial HEAD; no update needed | PASS: hosted run 41842370918, artifact 13329339275; SHA/ref checked | Explicit CI does not submit; historical managed run succeeded; current indexed SHA UNVERIFIED | PASS detection: 84 Gradle packages; runtime 53/53/53/57 for 26.1/26.1.1/26.1.2/26.2; 53 unresolved matches, exit 1 | Every advertised runtime manifest now queried locally with the proposed workflow's scanner | Prior 26.1-only snapshot missed changed 26.2 versions; scheduled integrated execution still pending; native/build-plugin gaps |
| mc/26.3 | Weekly configured; wrapper and Actions jobs succeeded at initial HEAD; no update needed | PASS: hosted run 41842321970, artifact 13330047089; SHA/ref checked | Explicit CI does not submit; historical managed run succeeded; current indexed SHA UNVERIFIED | PASS detection: 86 Gradle packages and 56 runtime packages; 11 unresolved matches, exit 1 | Version-level OSV detection for represented packages; default-branch alerts are not equivalent coverage | Same indexing, native binary, build-plugin and reachability limitations |

For each branch, the artifact was actually downloaded and its snapshot `sha` and
`ref` matched the maintained source. Resolution is also verified by clean local
candidate builds. Snapshot retention is verified from workflow policy and the
retrievable, non-expired hosted artifact. No local snapshot artifact is claimed
to populate the graph. The available SBOM endpoint returned a game dependency
inventory matching the former main build, including 1.21.11 mapped Minecraft and Netty 4.2.7; its metadata did not
bind the inventory to a source SHA/ref. Per-maintenance indexing is therefore
UNVERIFIED, not PASS. Native alert and security-update APIs returned 403.

## Effective version-update evidence

| Branch | Gradle run / inspected job | Actions run / inspected job | Observed result |
| --- | --- | --- | --- |
| mc/1.21.11 | 41853128695 / 126654493249 | 41853127855 / 126654487797 | Correct source SHA; wrapper 9.8.2 and all five referenced Actions current |
| mc/26.1-26.2 | 41853128170 / 126654488133 | 41853128298 / 126654491559 | Correct source SHA; wrapper 9.8.2 and all six referenced Actions current |
| mc/26.3 | 41853128945 / 126654492353 | 41853132293 / 126654504372 | Correct source SHA; wrapper 9.8.2 and all five referenced Actions current |

The jobs successfully fetched each branch and read its files. No open dependency
PR is expected for versions reported current. The earlier wrapper PR #2 shows
updates can be proposed, but does not prove that every custom pinned Gradle
property is understood. All three inspected Gradle logs checked **only the
wrapper**. Broader automatic version proposals for Loader/Loom/Minecraft are not
verified. Do not refactor working game dependency notation based on an untested
parser assumption. Maintainers must review stable upstream releases and pinned
`gradle.properties` during weekly dependency review; build and compatibility
checks remain mandatory for any update. Resolved security auditing covers the
represented runtime gap; it does not claim to solve build-plugin advisories.

## Runtime differences and individual findings

The hash-verified Mojang lists have 107 library entries on each of 26.1, 26.1.1,
and 26.1.2, with identical coordinates. Minecraft 26.2 has 131 entries, including
Netty 4.2.15 instead of 4.2.7, Log4j 2.26.0 instead of 2.25.2, and Guava
33.6.0-jre instead of 33.5.0-jre. Classifier normalization produces 53, 53, 53,
and 57 unique Maven package/version pairs. Static API compatibility does not
make those inventories identical. The proposed audit adds version-specific
runtime scopes to the existing central job rather than creating a second scan
workflow. The [inventory records](dependency-evidence/) retain coordinates,
manifest URL/hash, and maintenance source SHA; the [ledger](security-advisories.md)
records every advisory/package/version/group combination and review question.

A later runtime can resolve an older match without resolving the entire shared
compatibility group. For example, LZ4 1.10.1 resolves GHSA-cmp6-m4wj-q63q compared
with 1.21.11's 1.8.1, while other LZ4 advisories remain. Netty 4.2.15 resolves
several earlier Netty advisories but still has later ones. The ledger does not
collapse these observations into a whole-group clean bill of health.

## Recurring comparison and failure policy

`audit_dependencies.py` consumes the resolved snapshot, enumerates the configured
runtime versions, queries OSV, fetches every matched advisory's full data, and
compares against `docs/security-advisories.json`. The original strict snapshot
scanner remains available as a standalone tool and supplies the paginated OSV
query implementation.

- Identity is compatibility group + canonical Maven package/version + advisory
  ID. Repository qualifiers do not change identity; different package versions
  and groups do. Runtime scopes are independently compared.
- New IDs, newly affected versions/groups/scopes, and changed affected ranges,
  severity vectors/label, aliases, vulnerability details or withdrawn state fail
  and need review. A version range or alias change cannot inherit old approval.
- Known **Further investigation**, Actionable, Fixed or Resolved upstream matches
  still present, awaiting-investigation records, and high/critical or unknown
  upstream risks fail. The original three maintenance reports failed on 41, 53 and 11 matches.
- Explicit **Risk accepted** records require named authorization and a decision
  reference. Unchanged, reviewed **Not applicable** records require evidence
  excluding the advisory's necessary conditions and a matching
  `applicability_review`. A test that did not exercise an API cannot establish
  its absence. Reviewed low/moderate **Upstream-dependent** records may warn
  without failure only with a matching `upstream_review`. Both bindings require
  `source_sha`, `inventory_sha256`, `reviewed_by` and `evidence_reference`.
  The first two identify the exact product commit and the complete scoped
  inventory. Missing or stale bindings keep the match failing, even if the
  package itself has not changed. A warning stays visible. It does not accept
  risk, declare a fix, clear a disappearance or authorize release.
- Missing packages from a reviewed scope, empty/missing inventories, skipped
  snapshot entries, invalid source binding, missing advisory data, OSV API/error
  responses, malformed/duplicate ledger records, or expired reviews fail as
  **incomplete** (exit 2). Missing data never means clean or resolved. Legitimate
  dependency removals need an inventory-baseline review.
- Previously recorded matches absent from a complete scan are reported as
  **disappeared and needing review**, and keep the gate failing. A reviewed
  `Fixed` or `Resolved upstream` record may be reported as resolved only when
  its `resolution_review` records a reviewer and evidence reference and binds
  the exact source SHA and `inventory_sha256` emitted by the scan. The digest
  covers sorted package URLs in every Gradle/runtime scope, excluding ephemeral
  job timestamps. A changed source or inventory requires renewed review. Records
  remain in history; no risk is automatically accepted. Reviews expire within
  90 days, or earlier on changed inputs/before release.

Exit 0 means the reporting policy has no failing matches, **not** release approval;
exit 1 means findings need action; exit 2 means incomplete/invalid execution. The
workflow always retains available reports and writes a summary distinguishing
new/changed/known/resolved results. A snapshot-generation failure has an explicit
incomplete summary even if no JSON report could be generated. All unresolved
findings stay visible in full artifacts. The original fail-on-every-match policy
was considered, but cannot distinguish new scope from reviewed scope. Blanket
baseline suppression was rejected because it would hide unresolved serious risk.

Regression tests cover new advisories, versions, compatibility groups and runtime
scopes, existing reviewed findings, changed ranges/severity, resolved matches,
missing data, API errors, incomplete inventories and malformed/stale baselines.
Actual local OSV executions returned complete reports with expected failing
findings for every branch. An integrated scheduled run is still NOT RUN.

## Follow-up results for the current release selection

The scheduled and manual report uploads use
`dependency-audit-<run>-<attempt>-<index>` and
`candidate-dependency-audit-<run>-<attempt>-<index>`. Each index is local
to its matrix. For a partial rerun, retain the original attempt for each
unchanged job. Check the run, producing job, source commit, artifact ID
and archive digest before selecting a report. Older uploads can share a
name across retries. Keep their original names and IDs. The name alone
cannot establish source identity or clear an advisory.

Both jobs retain the original files before summarizing them. The job
summary shows the selected product commit, the artifact ID and the
archive SHA-256 when the upload step returns them. The two reports are
read independently. An unreadable report, a different product commit or
a different Gradle producer cannot supply counts for the selected job.
The other report remains visible. Check each producer step even when
the summary is readable. Neither summary counts nor an upload receipt
can clear a finding or establish release readiness.

The maintenance transition retains the original audits and their hashes.
Record a reviewed follow-up for an unchanged source and inventory separately
in `audit_followups` in
[`current-evidence.json`](version-consistency-1.0.0/current-evidence.json).
The map is keyed by group. Each entry carries the archived audit's
`source_commit`, `source_tree`, `source_ref`, and `snapshot_sha256`.
It includes a `dependency_report`, a `gradle_tool_report`, or both.
Each report reference contains `path` and `sha256`. Use a JSON file under
`docs/version-consistency-1.0.0/current-validation/audit-followups/`.
The Gradle reference and the completed Gradle report must both contain
`auditor_sha256` for the exact bytes of `scripts/audit_gradle_tool.py`.
The selector checks both against the reviewed source. A digest added only
to the reference cannot establish which tool produced an old report.
Preserve the original workflow archive and its run and attempt identity.
A self-reported digest cannot authenticate a run on its own. Keep historical
reports unchanged. An old incomplete report without the field stays pending.

The [upstream metadata review](dependency-evidence/gradle-upstream-review-2026-12-16.md)
is a separate decision from this format change. The pinned
[metadata](dependency-evidence/gradle-upstream-feed-2026-12-16-metadata.json)
has SHA-256 `de540e970901bebafd8f9feabc00309454f079ec09c4be7ab23bd714e6b32999`.
Check the ten selected descriptions and package ranges against the publisher,
including the three updated descriptions and the three additional records.
The [9.9.4 release notes](https://docs.gradle.org/9.9.4/release-notes.html)
cite nine of the ten. Use the [publisher record](https://github.com/gradle/gradle/security/advisories/GHSA-57jm-8cq8-3rhh)
for the older range below 6.7. The separate
[publisher policy](gradle-publisher-policy.md) describes the exact decision
and the deployment check. The owner must review the ten records before
integrating that policy. A missing deployment or a different policy stops
the tool before any upstream request. A completed report must also match
the executing auditor. Historical incomplete reports stay pending.

Retain the full result from the authoritative dependency audit against the
verified snapshot and all declared runtime inventories. The validator
replays its findings under the existing ledger policy, checks review
expiry, and checks that all previous findings remain accounted for.
Groups in `release/compatibility.json` use `docs/security-advisories.json`.
For a group still under transition monitoring, include a `reviewed_ledger`
reference with `path` and `sha256` for a reviewed ledger covering that
group alone. Its report can be produced with `audit_dependencies.py` using
that ledger and an audit configuration for that group. The production
compatibility configuration and authoritative monitoring keep their scope.
A changed inventory requires its own reviewed source-bound resolution before
it can replace the selected scope. The Gradle outcome must use the
verified Wrapper distribution and an independently reviewed upstream
metadata policy.

The two requirements clear independently for the named group. A missing
or incomplete follow-up stays pending. An unresolved or omitted finding
cannot clear the dependency requirement. The release authorizer still
requires the rest of the current evidence, exact-source CI, and deployment
approval.

### Transferring monitoring after review

Keep each transition pin active until its integrated commit has a complete
authoritative audit. When admitting a group, cover its exact product
configuration, add its branch to the scheduled maintenance matrix and
retain every inventory scope and advisory identity in the reviewed ledger.
The two monitors can overlap. The current selector checks the maintenance
matrix against the entire admitted configuration even when no transition
pin has moved. Adding a group requires the matching matrix entry in the
same change. This static check cannot establish that a scheduled job ran.
Verify actual source coverage before retiring the transition monitor.
Under the completed maintenance selection, only its
`monitoring` object can change to `{"state":"retired-authoritative"}`.

For each such change, select the complete authoritative dependency report
in `audit_followups` without a separate transition ledger. The validator
checks the original source and snapshot, all runtime and Gradle scopes, and
the reviewed outcome for each finding or disappearance. Known findings
that still fail remain release blockers. An incomplete report, an
unreviewed change, or missing coverage cannot support retirement. The
validator accepts only changes to the maintenance workflow's branch list
under the pinned workflow policy. Review any other workflow change and
its pin together. No monitor changes as part of adding these checks.

## Administrative disposition

Automatic Dependency Submission is **C — blocked by settings access**. It was
still generating managed runs during this round; [13 advanced-head runs on
2026-11-13](dependency-evidence/automatic-submission-2026-11-13.json) completed
successfully and an inspected run's submission step succeeded. The
[workflow API on 2026-11-14](dependency-evidence/automatic-submission-state-2026-11-14.json)
reported the managed workflow as `active`; the separate settings toggle remains
unreadable. The exact administrator action,
feature-preservation checks, reversibility and read-back procedure are in
[administrative controls](administrative-controls.md#automatic-dependency-submission--final-disposition-c).
No alert or graph setting was disabled and no graph-submission success is inferred
from an uploaded artifact.


## Focused integration follow-up — 2026-11-05

The [review-resolution record](review-resolution-2026-11-05.md) verifies the current
PR source snapshots and both OS artifacts. PR #9's retained snapshot and a local
warm-cache run omitted `net.fabricmc/intermediary@1.21.11`; the unchanged baseline
correctly reported an incomplete Gradle inventory. Re-running the same pinned
detector with `--refresh-dependencies` restored the exact reviewed package/version
set. The central weekly workflow now uses that option to make Loom re-resolve
cached mappings. This costs additional resolution/network time, without changing
pinned dependencies, cache write permissions, expected packages, or advisory policy.
Per-commit artifacts remain useful inspection records, but a successful upload
still does not prove inventory completeness, Graph indexing, or a clean scan.
No raw PR snapshot was rewritten to claim a different source/ref.

## Legacy candidate scan — 2026-11-05

The [candidate OSV report](dependency-evidence/legacy-candidate-osv-2026-11-05.json)
contains hash-verified Mojang runtime inventories for 1.21.4–1.21.10 and the
retained Gradle snapshots from PRs #13 and #14. The snapshots report PR merge
refs, not maintenance heads or proof of a GitHub Dependency Graph submission.
The scan queried 112 distinct package/version pairs and retained full advisory
records and stable group/package/advisory identities. It found **52** candidate
matches for 1.21.4–1.21.8 and **59** for 1.21.9–1.21.10. All are marked new,
unreviewed, and failing; none has been accepted or suppressed. Overlapping
matches are counted once per group and may refer to the same advisory.

This evidence covers candidate snapshots at their recorded SHAs, not the
unmerged baseline maintenance branches. It does not replace the authoritative
reviewed ledger, establish exploitability, audit native binary internals, or
prove a successful scheduled audit. Triage every finding and regenerate the
snapshots and ledger for the actual reviewed maintenance heads before adding
those groups to the authoritative audit matrix or release configuration.

The proposed Dependabot configuration retains updates only for `main` and the
three integrated maintenance implementations. The ten candidate `mc/*`
branches currently contain the 1.21.11 baseline and are not update targets.
The separate [maintenance target registry](../release/maintenance-targets.json)
records integrated source commits independently of release admission. CI
checks the recorded commit is an ancestor of the target branch and that its
current Minecraft metadata matches before an entry can be activated. After a
reviewed port is merged and maintenance auditing covers that group, a follow-up
coordination PR can add its target and both Dependabot ecosystems. Candidate
monitoring remains separate. Version updates are not an OSV audit or a
security-risk disposition.

Additional candidate PR-merge-ref scans are retained in
[1.21.2–1.21.3 evidence](dependency-evidence/legacy-candidate-1212-osv-2026-11-05.json)
and [1.19.4–1.21.1 evidence](dependency-evidence/legacy-candidate-more-osv-2026-11-05.json).
They recorded 45, 28, 28 and 42 unreviewed group-scoped matches respectively
for 1.21.2–1.21.3, 1.21–1.21.1, 1.20.5–1.20.6 and 1.19.4–1.20.4. All are
failing pending individual review; overlapping package/advisory identities
can occur across groups. Re-scan the eventual reviewed maintenance heads.

The [older candidate scan](dependency-evidence/legacy-candidate-older-osv-2026-11-05.json)
uses retained PR merge-ref Gradle snapshots and hash-verified runtime inventories
for all members of PRs #20–#22. It records 53 matches for 1.17–1.19.2,
27 for 1.15–1.16.5 and 24 for 1.19.3. Every group-scoped match is unreviewed
and failing; none is accepted. The same advisory may occur in multiple groups.

The [1.14 candidate scan](dependency-evidence/legacy-candidate-114-osv-2026-11-05.json)
contains 27 unreviewed, failing group-scoped matches; none is accepted.

The [unreviewed review index](legacy-security-triage-2026-11-05.md) groups the retained matches by candidate, severity and inventory scope without changing their failing status.

## Proposed scheduled legacy-candidate audit

### Candidate-to-maintenance transition

The separate `scripts/audit_maintenance_proposal.py` can also audit a pinned,
unmerged 1.0.0 proposal for an existing maintenance group. It verifies the
proposal branch, source SHA, Minecraft metadata and coordinated version, and
checks the maintenance branch, target and version list against the
compatibility group before using its mapping namespace. The proposal ref
applies only to that scan. The command uses the same Gradle, runtime and
supplemental mapping query as the scheduled audit.

The report labels the source as `maintenance-proposal`. Every current
match and every disappeared baseline match remains unreviewed and failing,
even if an older maintenance record had an accepted disposition. The scan
does not replace the authoritative scheduled audit or activate release
admission.

For the coordinator's release-workflow prerequisite, the active maintenance
head must also equal the registry's reviewed commit, contain the packaged-JAR
verifier and declare the coordinated mod version. If an existing maintenance
PR is merged, update that pin and refresh its security evidence through review
before the coordinator can pass; an old ancestor is not current scan evidence.

The candidate evidence remains the historical index even after a port is
integrated. Its optional `monitoring` field defaults to `{"state":"candidate"}`:
the scheduled audit checks the exact `candidate_head` on `candidate/mc-<group>`.
Changed, unreviewed heads fail the job; the workflow never follows a mutable
head automatically. GitHub currently deletes merged head branches automatically.
If a candidate branch has disappeared, the source check permits continued scans
of the pinned candidate commit only when GitHub identifies the matching PR as
merged into the correct maintenance branch, that branch is still at the merge
commit, and the merge and candidate have identical Git trees. A missing,
unmerged, changed, or mismatched source fails visibly. This temporary scan is
still labeled candidate evidence; it is not a current maintenance snapshot.
If the maintenance branch advances, the temporary path fails until the reviewed
transition is recorded, rather than silently following the new head.

After a port is reviewed and integrated, a coordination PR can register its
actual merged maintenance commit in `release/maintenance-targets.json` and
set `monitoring` to `{"state":"integrated-transition","source_sha":"<commit>"}`.
The transition audit checks the exact registered `mc/<group>` commit, the
declared game versions and its own source-bound snapshot. This preserves
monitoring even when the merged candidate branch is deleted and does not imply
release admission or advisory approval. The retained candidate baseline is
still compared by advisory and inventory identity; missing packages and
disappeared findings require review. A squash merge need not retain the old
candidate commit as an ancestor, so this transition instead relies on the
reviewed integrated registry pin and verified maintenance metadata.

Only after authoritative maintenance auditing includes the exact group,
runtime inventories and reviewed ledger can the evidence record be marked
`{"state":"retired-authoritative"}`. The old candidate evidence remains
historical; it is not relabeled as a maintenance scan. The audit matrix is
allowed to become empty only after every such handoff is validated. A missing
registry entry, unpinned change, missing authoritative ledger scope or absent
maintenance audit matrix entry fails closed.

The separate [candidate workflow](../.github/workflows/candidate-dependency-audit.yml)
selects every group from the checked-in candidate evidence, checks out its
`candidate/mc-*` branch, and rejects a moved head. It generates a read-only
Gradle snapshot, validates the snapshot's actual ref and SHA and the source's
exact Fabric version list, and scans the hash-verified Mojang runtime inventory
for **every** declared game version. Unknown snapshot entries, source drift,
missing data, malformed advisories and network/API errors make the job
incomplete. The [unreviewed baseline](candidate-advisory-baseline.json) pins the retained
scan reports by SHA-256 and validates every group, source, runtime scope,
package and advisory fingerprint. Each baseline source must be an ancestor of
the exact checked-out candidate head; an unrelated or force-pushed history fails. The audit detects new, changed and known
matches, plus previously observed matches no longer returned by OSV. Every
current match remains unreviewed and failing, and disappeared matches also
fail until investigated. Missing inventory entries, modified reports and a
baseline older than 90 days fail closed. This workflow does not write the
reviewed ledger, accept risk, submit a Dependency Graph snapshot, or authorize
a release. Reports are retained for 30 days.

A local live execution used the [retained PR-merge-ref snapshot](dependency-evidence/candidate-audit-114-snapshot-2026-11-05.json)
for candidate commit `4ed41c5ff3a0bbd2a4eece0afc9de6c5e98ef0a8` and all five
1.14 runtime manifests. The [full report](dependency-evidence/candidate-audit-114-live-2026-11-05.json)
contains 27 unreviewed failing matches and the audit exited 1 as intended.
A [subsequent baseline comparison](dependency-evidence/candidate-audit-114-baseline-live-2026-11-05.json)
identified all 27 as known and still failing, with no disappeared matches.
The snapshot ref is preserved as `refs/pull/23/merge`; it is not relabeled as a
maintenance branch. The workflow is proposed on this PR: a hosted scheduled run
has **not** occurred. It starts only after coordination changes are integrated
on the default branch. Update the evidence pin when a candidate head changes;
retire a candidate entry only after its actual maintained head is covered by the
authoritative reviewed audit and ledger. A deleted branch qualifies for the
narrow merged-candidate continuation above only while its integration can be
proved; other missing or moved sources fail visibly rather than appearing clean.


## Issue #45 targeted archive-parser follow-up — 2026-11-22

The source-bound [Commons Compress follow-up](dependency-evidence/critical-reachability-2026-11-21/commons-compress-runtime-followup-2026-11-22.json) adds a bounded test for the Mojang-supplied Commons Compress 1.8.1 TAR path. The vulnerable parser's allocation behavior reproduced, and fixed 1.21 rejected the same fixture. Attacker control over Realms server-produced TAR headers remains unverified. These 12 scoped rows are included in the 71 focused High occurrences and remain release-blocking; candidate and integrated OSV scans are unchanged and remain fail-closed. The pinned Linux/Windows component rerun passed on PR source commit `51ec66f`; hosted payload and ZIP digests are indexed in [the verification report](dependency-evidence/critical-reachability-2026-11-21/commons-compress-hosted-verification-2026-11-22.json).

## Issue #45 Netty SNI runtime evidence — 2026-11-22

The critical Netty SNI advisory is now bound to a full scan of all affected Mojang client/runtime JARs for each of 29 game versions. The scan and focused bytecode captures are indexed in the structured advisory ledger. It records no vanilla non-Netty `SniHandler` caller; this does not cover arbitrary third-party mods, launcher additions or Java agents. The 14 source-bound occurrences remain failing and release-blocking until upstream or runtime-scope questions are resolved. Candidate and integrated OSV inventories and counts are unchanged.

## Issue #45 priority-register timestamp contract

The register exporter first compares every verified observation of an advisory
selected by at least one Critical or High occurrence, including observations
reported at lower severity. Different effective severities or any different
advisory fields other than `modified` stop export and require review.

Schema 1 contains a nonempty string `modified` for each advisory and no
`modified_by_source`: every verified source must have the same timestamp.
Schema 2 is emitted only when at least one advisory has different timestamps
but otherwise identical observations. For each such advisory, `modified` is
null and `modified_by_source` maps every `source_kind|group` to its nonempty
timestamp string. Unmixed advisories in schema 2 retain the schema 1 shape.
The exporter checks these values and source coverage against the verified
reports; schema shape alone cannot establish source integrity. Unknown schemas,
missing or extra attribution, and contradictory timestamp values fail closed.
The retained SNI evidence consumer accepts only its pinned schema 1 baseline;
it cannot silently reinterpret an unreviewed schema 2 register. Neither schema
represents a finding clearance or risk acceptance.
