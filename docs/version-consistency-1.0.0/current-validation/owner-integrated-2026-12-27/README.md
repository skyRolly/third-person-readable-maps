# Integrated maintenance evidence, 2026-12-27 UTC

This checkpoint supports review of [#45](https://github.com/skyRolly/third-person-readable-maps/issues/45)
and [#46](https://github.com/skyRolly/third-person-readable-maps/issues/46).
Both issues remain open. No risk, runtime result, merge or release is authorized.

The coordinator at intake was `455df345c281b5bd26bd6bd14db7cb39d3f0bf9f`.
[The previous selector](previous-evidence.json) retains all 30 outstanding
items. The source pins, monitoring rules, release inputs and earlier evidence
are unchanged. This checkpoint fills 13 build records, 13 dependency inventories,
hosted product results, entrypoint fixtures and adjacent-version controls.
The builds also expose static and runtime requirements for each group.
All 48 static results are present. The remaining 14 selector items comprise
13 runtime groups and a rehearsal. These counts exclude the security gates.

## What ran

- [Hosted pushes](hosted.json) identify the integrated product commits, trees,
  actual run attempts, jobs and archive digests. The head and checkout are the
  same commit for these push records. Twelve groups used product CI. Their
  merge-integration jobs were skipped on push. The 26.3 push used bounded
  maintenance validation. Two more bounded runs corroborate 1.21.11 and
  26.1-26.2. No merge simulation is inferred. Each platform produced the same
  JAR bytes for its group. The [December 19 comparison](../selection-2026-12-19/builds.json)
  also matches all 13 JAR digests across different source identities.
  Unconfirmed temporary name cleanup remains unconfirmed.
- [Builds](builds.json), [packaged metadata](metadata.json) and
  [static coverage](static.json) refer to those exact uploaded JARs.
  [Log excerpts](logs.json) retain the job output used for each record.
  Platform names identify the runners. An individual library check has only
  the scope recorded in its actual output.
- [Three local Linux fixture runs](entrypoints.json) exercised each distinct
  packaged verifier adapter on its listed source with ten successful tests
  each. Other groups with byte-identical scripts and fixtures were compared,
  not counted as executions.
- [Nine adjacent-version checks](negative.json) used the actual packaged
  JARs. The initial missing-member classifier recognized eight. The ninth,
  1.19.3 on 1.19.2, rejected a missing pinned JOML dependency. The official
  1.19.2 metadata omits it. The same JAR passed the supported 1.19.3 check
  with JOML 1.10.5. The record retains both the original diagnostic and the
  positive control.

## Security inventory and owner review

The scanner controller was `f22b63c0bc8413efc64113ab3c436598f065deae`.
The historical [transition run](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52005402768)
produced 385 failing occurrences. The 1.14 group completed its inventory
on attempt 2 and the 1.21.4 group on attempt 3. The other eight groups
use attempt 1. Jobs copied into later attempts contribute no new results.
The [three authoritative groups](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52005406983)
contributed 105 on attempt 1. These original jobs resolved dependencies
on the selected product sources. This review rechecked the archives, graphs,
reports and baselines offline. No new OSV scan is claimed.

[All 490 occurrences](audit-summary.json) still fail. They cover 243 distinct
package-version and advisory pairs across 89 advisories. Of these occurrences,
424 appear in both the Gradle and declared runtime inventories and 66 only
in runtime inventories. The 471 known and 19 changed rows are comparisons
with the respective repository ledgers. The changed fingerprint fields are
limited to `affected` for GHSA-xxph-c9ww-hj94 (16) and GHSA-hgj6-7826-r7m5 (3).
Each group's `audit/<group>/resolution.json` records the deltas, job, attempt
and original hashes. The report projection keeps all matches and replaces
upstream advisory bodies with canonical JSON digests. The snapshot is the
original graph. A successful integrity check cannot clear a finding.

All 13 tool audits remain incomplete. The [Gradle metadata comparison](gradle-metadata-comparison.json)
matches all 31 previously recorded projections, including the 10 pinned
entries and UTF-8 description digests. The API's extra `vulnerable_functions`
field was outside the retained projection. This comparison does not assess
new records or replace the [independent review](../../../dependency-evidence/gradle-upstream-review-2026-12-16.md).
Retain the review gate. The historical credential-owner assessment remains
separate. Record its outcome without secret values.

The [seven static server identities](server-identities.json) bind six fresh
official file reads and a rehash of the retained 26.2 server and library
to launcher metadata. No server was started. The 14 process observations
and six compression observations remain open. No installed library use
or security disposition follows from a file match.

The automatic consumers on [main CI](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52013187587)
and the [Mojang runtime check](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52013187662)
could not find the separate exact-source observation. The registered
workflow had zero matching dispatches at the recorded readback. Keep both
profiles and their Linux and Windows artifact checks in place. Neither
product scanner run supplies that evidence.

## Actual client work

[Launcher metadata](launcher-metadata.json) confirms the audit's declared
library inventories and Java requirements for 48 versions. [Comparing the
older release inputs](launcher-delta.json) found 32 changes in JVM arguments,
26 asset index changes and five FreeType coordinate updates across 26.1
through 26.3. Download identities and Java majors agree for every version.

Use a copy of the [blank owner matrix](owner-matrix.csv) on authorized hosts.
Start with [1.21.11](https://github.com/skyRolly/third-person-readable-maps/actions/runs/51995312825).
Verify the downloaded ZIP and the installed JAR against [hosted.json](hosted.json).
Record actual Java, Fabric Loader, renderer, hardware device, driver, OS,
source, installed digest, UTC time and comparison controls. Recheck any
changed build or installation. The [map input inventory](map-inputs.json)
shows older numeric tags and newer typed components. The owner still needs
to confirm the contract for a valid zero ID.

1. Compare the unmodified JAR and no-mod control on a real hardware GPU.
   Cover both dominant hands, both map slots, the other hand empty and
   occupied, missing data, poses, movement and hand invisibility. Check
   first person and post-render GL state. Retain logs and screenshots.
2. Observe distinct multiplayer host and observer clients and actual map
   updates. Record the evidence of synchronized state. Isolate the large
   foreground shape using matched controls. Do not infer its cause from
   the smaller dropped items.
3. Bind independently reviewed observations to every approved source and
   JAR. This worksheet is outside the release evidence directory. Do not
   submit placeholders as attestations. Defer strict release evaluation and
   the non-publishing rehearsal until their prerequisites have been satisfied.

## Offline checks

From the coordinator root at this checkpoint, run

```sh
python3 scripts/validate_current_evidence.py
python3 scripts/verify_integrated_inventory.py
python3 -m unittest discover -s tests -p test_integrated_selection.py -v
```

The inventory command verifies the pinned index by default. For a full
audit replay supply `--audit-archives /path/to/original-audits` with the
26 original GitHub artifact ZIPs named by numeric artifact ID followed
by `.zip`. Missing or changed inputs must fail. The optional consistency
check `python3 scripts/validate_current_evidence.py --require-complete`
must still exit 1 while evidence is pending. This check is separate from
release authorization.
