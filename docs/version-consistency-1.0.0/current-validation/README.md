# Current candidate validation

The [current selection](../current-evidence.json) and [source pins](../current-heads.json)
are the authoritative mutable entry points. Files in this directory contain
observations for the source and artifact identities recorded inside them; until
the selection marks a result observed, an older file does not certify a newer
head. The [November 16 index](../late-review-2026-11-16.json) preserves the
preceding build, static and hosted-check identities.

Build, packaged metadata, static coverage, adjacent-version controls, hosted
checkout/artifact records, and the non-publishing rehearsal are reconciled by
`scripts/validate_current_evidence.py`. Its pending states remain visible and
never authorize release. The rehearsal's harness controls are distinct from
production aggregator controls.

## December 27 integrated observations

The [integrated checkpoint](owner-integrated-2026-12-27/README.md) covers
13 maintenance groups and 48 versions. It preserves the original job attempts,
failed audits and the previous all-pending selection. All 490 dependency
matches remain blocking. Runtime acceptance, independent security review
and the candidate rehearsal are outstanding. See the
[owner worksheet](owner-integrated-2026-12-27/owner-matrix.csv) for the
installed-client inputs and the exact JAR digests.

## December 19 selection

The [December 19 migration record](selection-2026-12-19/migration.json)
reconciles the previous selected source and tree with each of the 13 current
product refs. The prior selection and source pins are retained byte-for-byte
in that directory. The selected build, metadata, static and hosted records
use original hosted job identities. Linux has 48 retained version-level API
observations and Windows has six, all from the three maintenance groups.

The ten candidate product heads retain distinct PR integration job records.
The three maintenance sources are push builds. Their selected PR fields are
null. An unconfirmed export cleanup remains unconfirmed. The audit registry
and all original security reports remain untouched, and monitoring on the
newly selected heads is explicitly pending where its configured pins differ.

The selected version 2 rehearsal was executed on coordinator
`eafaea45f3a5605384100cf5093157f0f2d2d355`. The December 19 selection
validates that original source and outputs. Reviewable provenance is
available in `replay-provenance.zip`; private receipts and original build
archives remain in the controlled supplement. The normal consistency check
reports that controlled material as pending when it is unavailable. A local
verifier with the original archive can check the same record and product
bytes without rerunning the rehearsal.

```sh
python scripts/validate_current_evidence.py
python scripts/validate_current_evidence.py --rehearsal-archive /absolute/prior-evidence.zip
python scripts/validate_current_evidence.py --require-complete --rehearsal-archive /absolute/prior-evidence.zip
```

The two representative packaged-verifier entrypoint fixture suites were run
against the exact selected intermediary and official source trees on
isolated Linux. The selected logs bind ten passing tests for each namespace.
They are synthetic fixtures and do not execute the selected Minecraft mod.
Current-source runtime and security, adjacent-version negative controls and
operational monitoring remain pending.
Strict completion returns 1 for pending evidence and 2 for inconsistent
claims. The original v2 receipt and source tests still apply when replaying
the controlled archive. Release authorization is unchanged.

The cross-branch verifier check still compares every common file byte for
byte. The shared product manifest also pins the official entrypoint fixtures
per compilation target. The coordinator checks those exact pins against the
selected source and maintenance registry. The 26.1 and 26.3 tests retain
different launcher JOML pins.

## Historical November validation

The prior rehearsal index and its November 21 inputs are retained unchanged.
The owner-policy refresh in `rehearsal-2026-11-21-owner-policy/` retains exact
hosted Linux and Windows archives for all 13 selected sources, their raw CI
logs for the three integrated branches, and fresh API-verifier output. It
checks each archive digest and confirms that both platform archives contain
the same expected JAR bytes. The fresh non-publishing rehearsal uses those
archives and the updated coordinator code. The historical evidence selection
pointed to its index, manifest, checksums, and negative controls.

That maintenance selection used these branch tips at the time:
`mc/1.21.11` (`ec61f4c`), `mc/26.1-26.2` (`b7620ef`), and `mc/26.3`
(`38bac1c`). Their Linux and Windows CI, wrapper preflight, packaged API
verification, and clean builds passed on those exact commits. Current-source
security inventory and runtime evidence remain pending for these branches;
earlier source-bound scans and runtime reports keep their original identities
in the preserved snapshot and historical records.

The [continuity erratum](../../dependency-evidence/issue45-review-fixes-2026-11-22/build-continuity-erratum.json)
clarifies a stale `same_as_previous` value in the retained November 22 build
snapshot for these three groups. Their source commits changed, while their
previous and integrated JAR hashes match. The erratum verifies the retained
archives and separates source identity from artifact identity; it leaves the
original snapshot bytes unchanged. Run
`python3 scripts/validate_issue45_build_continuity.py` to check it.

The Gradle 9.9.2 update changes the distribution and the JAR manifest version
field. Fresh source-bound dependency resolutions and advisory scans are being
collected. Earlier OSV reports and runtime observations retain their original
source and artifact identities; neither a previous scan nor a previous JAR is
relabelled as a fresh result. See the [late-review worklog](../../worklogs/late-review-2026-11-16.md)
for the targeted 1.14 diagnostic, upstream Gradle advisories and outstanding gates.
