# 1.0.0 release readiness

## January 2, 2027 UTC

The [optional provider review](version-consistency-1.0.0/current-validation/codec-provider-review-2027-01-01/README.md)
accounts for three runtime-only matches in 1.18 through 1.18.2.
Of 786 visible occurrences, 318 original and 272 embedded Netty matches
still block release. The 196 remaining entries comprise 172 upstream
warnings and 24 source-specific decisions. All thirteen groups remain
blocked. No runtime observation or production approval is implied.

The later [legacy XML review](version-consistency-1.0.0/current-validation/legacy-xml-review-2027-01-02/README.md)
accounts for three additional matches. The remaining 587 consist of 318
original and 269 embedded Netty matches. All 13 groups remain blocked.
The 172 upstream warnings and 27 scoped non-applicability decisions remain
visible. No risk was accepted.

The [LZ4 review](version-consistency-1.0.0/current-validation/lz4-provider-review-2027-01-02/README.md)
accounts for eight more matches. Of 786 visible matches, 579 still block
release across all 13 groups. The 314 direct and 265 embedded matches
include all four remaining 26.3 findings. No risk was accepted.

The [native engine review](version-consistency-1.0.0/current-validation/tls-engine-review-2027-01-02/README.md)
covers five direct Netty handler matches. Of 786 visible matches, 309
direct and 265 embedded matches still block release. All 13 groups
remain blocked, including the four unresolved matches for 26.3.

## January 1, 2027 UTC

The [embedded-module audit](version-consistency-1.0.0/current-validation/aggregate-audit-2027-01-01/README.md)
added 296 matches to the original 490. The subsequent
[HAProxy review](version-consistency-1.0.0/current-validation/codec-review-2027-01-01/README.md)
excluded exactly three matches because the required outbound encoder is
absent. The [HTTP format review](version-consistency-1.0.0/current-validation/http-codec-review-2027-01-01/README.md)
excludes six additional matches limited to two handlers in 4.1.25.Final.
The [subnet review](version-consistency-1.0.0/current-validation/subnet-review-2027-01-01/README.md)
excludes three more because that release lacks the required comparison API.
The [ClientHello review](version-consistency-1.0.0/current-validation/hello-review-2027-01-01/README.md)
excludes nine findings on the release that predates the buffer feature.
All 786 matches remain visible. The 593 blocking occurrences comprise
318 from the original inventories and 275 from embedded Netty components.
The other 193 are 172 upstream warnings and 21 source-specific decisions.
No group is cleared for release. Class inventories do not establish
runtime security or acceptance on installed clients.

### Earlier checkpoint

The [maintenance audit](version-consistency-1.0.0/current-validation/maintenance-audit-2027-01-01/README.md)
covers all 13 product commits and 48 versions. Each Gradle 9.9.4 tool
check passed. Each dependency job failed. The current selector preserves
all 13 dependency blockers. The two platform input reviews cannot supply
the required runtime observations. A non-publishing rehearsal and separate
owner authorization still apply under the [owner policy](owner-only-integration-policy.md).
The entries below describe their respective dates.

## December 31, 2026 UTC

The [current selection](version-consistency-1.0.0/current-evidence.json)
covers 13 integrated groups and 48 versions. Three groups have maintenance
monitoring and ten retain their exact transition pins. Keep those pins
through [the monitoring overlap](dependency-monitoring.md#transferring-monitoring-after-review).
The maintenance matrix must match the admitted groups before any retirement.
Neither configuration coverage nor a successful input review supplies a
current advisory disposition or an independent runtime observation.

The [owner policy](owner-only-integration-policy.md#release-authorization)
supersedes earlier requirements for installed-client testing, an independent
deployment reviewer and the historical Issue #45 account assessment.
Disclose all versions without client observations. The account assessment
remains unverified. Dependency and Gradle reviews, independent runtime security
observations and a non-publishing rehearsal remain outstanding. Draft and
publication each require a fresh owner dispatch subject to any configured
environment controls. There is no production authorization.

## December 27, 2026 UTC

**Release remains blocked.** All 13 maintenance sources have been integrated.
The [checkpoint](version-consistency-1.0.0/current-validation/owner-integrated-2026-12-27/README.md)
records the actual product pushes and failing audits. Independent security
evidence, advisory review, tool review, the credential-owner assessment and
installed-client acceptance remain open. The selector still requires runtime
observations and a non-publishing rehearsal. Keep the ten transition monitors
active and retain the existing three-group release configuration.

Use the [owner integration policy](owner-only-integration-policy.md) for
manual inspection. The following November snapshot preserves the status,
instructions and links from that time. Its historical rehearsal and source
checks cannot authorize the current sources.

## Historical gate matrix from 2026-11-21

**Not release-ready.** Version 1.0.0 is the coordinated proposal, not a
publication authorization. The [2026-11-04 gate history](release-readiness-2026-11-04.md)
and [historical 0.0.2 evidence](historical-0.0.2-2026-11-05/) remain intact.
The [November 13 gate snapshot](https://github.com/skyRolly/third-person-readable-maps/blob/1d47857ae681c5493914a032788d80e644466c02/docs/release-readiness-1.0.0.md)
remains available at its original commit.
The owner-only integration policy supersedes the branch-protection,
independent-PR-review, and staged-protection requirements in this earlier
matrix; see [the current policy](owner-only-integration-policy.md) and
[Issue #44](https://github.com/skyRolly/third-person-readable-maps/issues/44).
The matrix and sequence below preserve the earlier planning snapshot. The
current integration state is reconciled here and in the mutable evidence files.
The release environment approval, security disposition, exact-source CI,
runtime evidence, and publication safeguards remain separate gates.
The ten legacy `mc/*` targets are placeholders until their ports are reviewed
and integrated; an open PR is not an integrated branch.
The [current evidence selection](version-consistency-1.0.0/current-evidence.json) identifies the updated proposal heads. Final proposed-head clean builds, hosted CI and the non-publishing candidate rehearsal have been recorded. All 13 JAR hashes change with the Gradle 9.9.2 manifest update; the 1.14 JAR also contains a rendering-state correction. Earlier runtime observations retain their original artifact identities and do not establish exact-current-artifact acceptance.

## Current owner-only integration status — 2026-11-21

- GitHub read-back reports `protected: false` and no effective branch rules for
  `main` and all 13 `mc/*` targets. The repository and inherited rulesets list
  is empty. Owner integration does not require an independent PR approval.
- The latest integrated sources are `mc/1.21.11`
  (`ec61f4cf3c6d72558c35e919bf865fa9b51bf0d1`, latest source merge #37),
  `mc/26.1-26.2` (`b7620ef8174180698cc36d273981aeadd3447941`, #38), and
  `mc/26.3` (`38bac1c010250838b47f6f16f98a5ced5e0d7b8a`, #39). Their current
  Linux and Windows push CI, Wrapper preflight, clean build, and packaged API
  verification passed. The matching run IDs and archive digests are recorded
  in [current hosted evidence](version-consistency-1.0.0/current-validation/hosted-checks.json).
- PRs #13, #14, and #16–#23 remain open at their recorded exact heads. Their
  Linux and Windows builds and current-source API checks pass, but their latest
  source-bound scans report 385 unresolved advisory occurrences across the ten
  proposals. No risk is accepted. Those findings block integration under the
  security-first policy.
- The fresh owner-policy rehearsal validates all 13 selected sources and 48
  versions using exact Linux and Windows CI archives. Its checksums pass and
  its scope remains candidate-only. Current-source security inventories are
  pending for the three integrated tips; runtime evidence remains pending for
  every latest selected source.
- Runtime acceptance remains separate. Full graphical acceptance on all
  current artifacts is incomplete, hardware-GPU testing has not run, and the
  multiplayer record is a partial 1.21.11 LAN observation without packet
  instrumentation or coverage of the other versions.
- No tag or release has been created. Issue #44 records the latest #15
  coordination-check results and remaining audit status.

| Gate | Status | Evidence and remaining action |
|---|---|---|
| Coordination-only architecture | PASS | `main` owns coordination and no game Gradle project. Preserve that separation. |
| Compatibility grouping | PENDING REVIEW | Ten proposed legacy groups and proposals for three existing maintenance groups cover 48 explicit versions. No new split is proposed; independent acceptance remains. |
| Version synchronization | PENDING REVIEW | All 13 proposed product heads and the proposed coordinator use 1.0.0. The actual integrated branches remain 0.0.2 until reviewed PRs merge. |
| Local credential exposure assessment | PENDING REVIEW | The first local 9.9.2 compatibility and initial final builds inherited a repository-write-capable `GH_TOKEN`. No release-auditor credential was present; no literal token appeared in the captured logs, but disclosure by other means was not ruled out. Subsequent build subprocesses strip credentials. The credential owner should assess and rotate or revoke it if appropriate. |
| Wrapper build security | PENDING REVIEW | Canonical preflight remains in place. Final-head preflight, builds and hosted Linux/Windows runs passed; independent review is pending. |
| Verification implementation | PENDING REVIEW | Discriminating JVM and packaged-entry-point fixtures cover the shared corrections. The bounded contract explicitly rejects unproven platform-member inheritance and other unsupported patterns; independent review remains required. |
| Current artifact static compatibility | PASS | The bounded packaged verifier passed on all 48 versions using the exact clean-built proposal artifacts; independent review and runtime acceptance remain separate. |
| Proposed-head Linux CI | PASS | All 13 product and three 0.0.2 security proposals passed on synthetic merge trees equal to their proposal trees; hosted archives match local builds. |
| Proposed-head Windows CI | PASS | All 13 product and three 0.0.2 security proposals passed on synthetic merge trees equal to their proposal trees; hosted archives match local builds. |
| Coordination CI | BLOCKED | Coordination tests and workflow lint now run independently of a separate live-release prerequisite job. The latter remains blocked while integrated maintenance sources lack the proposed verifier and version; strict release authorization requires both checks and rechecks the live sources. |
| Installed-client startup | PENDING REVIEW | Earlier local-world observations retain their original source and artifact identities. The current 1.14 JAR has a targeted instrumented software-GL diagnostic; full current-artifact and approved-source acceptance remains open. |
| Rendering-state and map-ID correctness | PENDING REVIEW | Targeted legacy probes support the texture, lighting and NBT guards. All 19 component-era codecs normalize the tested malformed numbers to zero before rendering; paired candidate/no-Mod loading controls found matching behavior. No additional Mod-specific discrepancy is established by those controls. Remaining synchronization, graphical and independent acceptance requirements are tracked separately. |
| Owner acceptance of map-ID contract | PENDING REVIEW | The proposed contract preserves the typed ID supplied by Minecraft, including valid zero; owner review and any decision about broader decoding changes remain outstanding. |
| Foreground anomaly investigation | BLOCKED | A [dropped-item control](foreground-item-entities-2026-11-13/) explains particular small shapes in one 1.21.11 scene. The large historical shape did not recur in limited candidate/no-mod comparisons; its original conditions were not reproduced and its cause remains unresolved. |
| Full graphical acceptance | NOT RUN | Controlled probes and partial screenshots do not cover all hands, poses, state restoration and first-person behavior on all final artifacts. Independent assessment is required. |
| Hardware-GPU testing | NOT RUN | Existing fresh diagnostic clients used Xorg/Mesa software rendering. |
| Multiplayer testing | BLOCKED | A later [instrumented 1.21.11 LAN repeat](multiplayer-smoke-2026-11-14/instrumented-2026-11-15/) observed the renderer's map-ID-2 lookup return no data before the host gave that map to the observer and data in the same second as the give command. Packets were not instrumented; the earlier observation, other versions, broader interactions and independent multiplayer acceptance remain open. |
| Security advisory disposition | FAIL | Fresh source-bound scans report 385 failing legacy-candidate occurrences and 105 separately scoped unmerged-proposal occurrences; the latest integrated scans report 105 unresolved occurrences. The [critical Netty TLS review](dependency-evidence/advisory-dispositions/netty-critical-tls-2026-11-15.json) advances 10 candidate, four integrated and four separately scoped unmerged-proposal matches; it establishes neither reachability nor a fix. Earlier Log4j and Netty investigations remain open; no risk is accepted. |
| Dependency monitoring | BLOCKED | Proposal-head inventories and audits were refreshed, and placeholder Dependabot targets are absent. The lifecycle transition and authoritative monitoring for each eventual merged source require reviewed activation; unresolved findings continue failing. |
| Effective branch protection | FAIL | On [2026-11-21](admin/branch-rules-observation-2026-11-21.json) the branch API reported `protected: false` for all 14 existing and intended targets; visible repository/parent rulesets were empty. Detailed legacy protection settings were inaccessible. Administrator action and read-back are required. |
| Independent source approvals | PENDING REVIEW | The 13 product PRs are ready for review; the coordinator's review status follows its final ordinary CI. All remain unmerged and eligible independent reviewers must approve the final heads. |
| Reviewed and integrated source HEADs | PENDING REVIEW | No requested source PR was merged in this round. Integrate only after protection and independent review. |
| Exact merged-head CI | NOT RUN | No final merged heads exist yet. Require the Linux, Windows and coordination checks on the exact resulting commits. |
| Release environments | BLOCKED | The refreshed environments API returned zero visible environments. An administrator must create or verify the protected draft and publication environments and independent reviewers, then read the settings back. |
| Independent deployment approval | BLOCKED | No deployment has been requested or approved. |
| Auditor access | BLOCKED | Configure and verify the read-only auditor credential through the administrator without exposing its value. |
| Tag protection | BLOCKED | A tag-only policy and authorized creation path require administrator review and read-back. No tag was created. |
| Runtime evidence | BLOCKED | Strict reports must bind every game version to the reviewed source commit and actual artifact SHA-256; local partial probes are insufficient. |
| Provenance and checksums | PENDING REVIEW | Candidate source, hosted artifacts, checksums and rehearsal provenance are recorded; strict approved merged-source provenance remains pending. |
| Non-publishing rehearsal | PASS | The current proposed sources and artifacts passed 13-group, 48-version candidate aggregation, checksums and 18 controls (three harness-only); this is not strict production authorization. |
| Live release authorization | FAIL | Security, integration, protection, review and runtime gates above are unsatisfied. |
| Draft preparation readiness | BLOCKED | The owner has not authorized draft creation, and prerequisite gates are unsatisfied. |
| Public publication readiness | BLOCKED | No approved draft or separate publication authorization exists. |

## Safe future integration sequence

1. Establish and read back baseline protection and eligible independent
   reviewers. Review the narrow 0.0.2 security PRs #34–#36 first. Protect each
   intended legacy target before its port is integrated; protection alone does
   not activate the placeholder or its dependency monitoring.
2. After independent approval and owner-controlled integration of #34–#36,
   update #31–#33 from their new bases without rewriting history, resolve the
   documented conflicts, and obtain fresh review and exact-head checks. After
   their integration, refresh source-bound security evidence and recheck the
   coordinator's live prerequisites. Integrate #15 under the baseline main
   policy, then require and read back both final main checks before any strict
   release authorization. See [the staged protection procedure](administrative-controls.md).
3. Integrate a reviewed legacy port only with its candidate audit covered. The
   repository currently auto-deletes merged PR branches; the candidate audit
   can continue using the exact candidate commit only while the merged target
   has the identical tree and has not advanced. Promptly review a follow-up
   coordination PR that pins the actual merged maintenance commit, changes the
   group to `integrated-transition`, and activates that branch's Dependabot
   Gradle and Actions entries. Changed or unprovable source fails closed.
4. Keep the group in transition monitoring until an authoritative audit matrix,
   runtime inventories and reviewed ledger cover it. Release configuration
   admission is a separate reviewed decision after its acceptance gates pass.
5. Reconcile dependency-update PRs against updated targets, refresh all runtime
   evidence and advisory dispositions, run exact-merged-head CI and a fresh
   non-publishing rehearsal, then independently evaluate release authorization.
   A later owner instruction is required before draft or public release actions.

The [workflow API](dependency-evidence/automatic-submission-state-2026-11-14.json)
reported GitHub-managed Automatic Dependency Submission `active` on 2026-11-14.
It ran successfully on all 13
advanced product heads on [2026-11-13](dependency-evidence/automatic-submission-2026-11-13.json);
the separate settings toggle has not been independently read back.
The existing administrative disposition requires the administrator to disable
that managed submission while preserving Dependency Graph, Dependabot alerts
and security updates; verify the setting and subsequent run history separately
from the repository's Maintenance Dependency Audit. See
[administrative controls](administrative-controls.md).
