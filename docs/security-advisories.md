# Security advisory ledger

## Native engine on 2027-01-02 UTC

The [engine and bridge inventories](version-consistency-1.0.0/current-validation/tls-engine-review-2027-01-02/README.md)
narrow five High matches for GHSA-4g8c-wm8x-jfhw to stock inputs that
lack a native SSLEngine. The separate SNI findings remain unresolved.
Of 786 visible matches, 574 block release.

## LZ4 provider on 2027-01-02 UTC

The [LZ4 review](version-consistency-1.0.0/current-validation/lz4-provider-review-2027-01-02/README.md)
covers eight Netty Lz4FrameDecoder matches. It leaves all findings for
versions with a provider in place. The decision covers neither the LZ4
library itself nor another decoder. Of 786 visible matches, 579 block release.

## Legacy XML provider on 2027-01-02 UTC

The [build and launcher comparison](version-consistency-1.0.0/current-validation/legacy-xml-review-2027-01-02/README.md)
covers three Netty 4.1.25.Final XmlDecoder matches. The required Aalto
classes are absent from the reviewed inputs. The separate XmlFrameDecoder
matches remain unresolved. Of 786 visible matches, 587 block release.

## Optional providers on 2027-01-02 UTC

The [provider and class comparison](version-consistency-1.0.0/current-validation/codec-provider-review-2027-01-01/README.md)
covers the XML, HTTP and HTTP/2 matches in the 4.1.68.Final aggregate for
1.18 through 1.18.2. It requires the exact stock class paths without Aalto
or Brotli4j. All 786 matches remain visible and 590 block. No additional
software, other aggregate, Gradle input or other advisory is covered.

## Legacy buffer review on 2027-01-01 UTC

The [published feature and class comparison](version-consistency-1.0.0/current-validation/hello-review-2027-01-01/README.md)
covers nine occurrences limited to the embedded 4.1.25.Final handler.
The other 32 occurrences of these advisories keep their existing decisions.
Of 786 visible matches, 593 still block release. No risk was accepted.

## Subnet API review on 2027-01-01 UTC

The [rule method comparison](version-consistency-1.0.0/current-validation/subnet-review-2027-01-01/README.md)
excludes exactly three source-specific occurrences of GHSA-3qp7-7mw8-wx86
for the 4.1.25.Final handler. The 13 other matches for this advisory
remain unresolved. Of 786 visible matches, 602 still block release.
No advisory was removed or risk accepted.

## HTTP format review on 2027-01-01 UTC

The [review of the selected handlers and archives](version-consistency-1.0.0/current-validation/http-codec-review-2027-01-01/README.md)
narrows GHSA-f6hv-jmp6-3vwv to five blocking matches. The six 4.1.25.Final
matches remain visible as inapplicable for their exact inventories. Keep
every other compression finding under separate review. In total, 605 of
786 occurrences still block release. No risk was accepted.

## Scoped outbound encoder decision on 2027-01-01 UTC

The [codec review](version-consistency-1.0.0/current-validation/codec-review-2027-01-01/README.md)
retains 611 blocking keys and 175 visible non-blocking matches. Three of
those matches refer to a required outbound encoder absent from the pinned
4.1.25.Final archives. The other 172 are upstream warnings. All HAProxy decoder
findings and the later encoder remain under investigation.

## Embedded dependency review on 2027-01-01 UTC

The [aggregate review](version-consistency-1.0.0/current-validation/aggregate-audit-2027-01-01/README.md)
adds 296 blocking records for byte-matched components in 19 games.
All 490 previous records retain their decisions. The 786 selected matches
include 614 blocking keys and 172 visible warnings. No risk was accepted.

## Default logging review on 2027-01-01 UTC

The [Linux configuration reads](version-consistency-1.0.0/current-validation/default-logging-2027-01-01/README.md)
covered all 48 games. No root appender selected a JSON template or JSON
message pattern. The 13 matches for GHSA-qv9r-c865-cp47 stay open because
the sample cannot establish how the running game formats messages.

## Publisher comparison on 2027-01-01 UTC

The [publisher archive review](version-consistency-1.0.0/current-validation/publisher-adoption-2027-01-01/README.md)
checks both client and server library bytes, platform rules, specific
advisory boundaries and later publisher adoption. It retains 23 additional
Low or Moderate matches as upstream warnings across six selected games.
All 490 matches remain visible. The 318 failures include all 22 Critical
and 177 High occurrences. No library or supported game changed.

## Native transport review on 2027-01-01 UTC

The [platform review](version-consistency-1.0.0/current-validation/native-transport-review-2027-01-01/README.md)
compares both architectures for the Linux and macOS transports. The four
Moderate matches stay visible as upstream dependencies. The follow-up
audit preserved all 490 occurrences. It reports 341 blockers and 149
warnings. All Critical and High occurrences still block release.

## Maintenance result on 2027-01-01 UTC

The [first unified audit](version-consistency-1.0.0/current-validation/maintenance-audit-2027-01-01/README.md)
reproduced all 490 matches against the reviewed ledger. All 13 groups
remain blocked. No advisory decision, review deadline or risk acceptance
changed in the monitoring handoff.

## Distribution review on 2026-12-31 UTC

The [maintenance review](version-consistency-1.0.0/current-validation/dependency-review-2026-12-31/README.md)
covers every current product. It keeps all 490 original failures in scope.
The proposed ledger retains 145 visible warnings and 345 blocking matches
in an offline comparison. All Critical and High matches still block.
No original workflow conclusion has changed.
No disappearance, non-applicability, risk acceptance or runtime safety
claim is made. See the [monitoring policy](dependency-monitoring.md) for
the conditions that invalidate an upstream warning.

The [input comparison](owner-only-integration-policy.md#maintenance-expansion-with-retained-audit-failures)
checks the expansion against the original failures in
[failed-reports.zip](version-consistency-1.0.0/current-validation/dependency-review-2026-12-31/failed-reports.zip).
It contains the exact predecessor ledger, a source index and 13 original
GitHub artifact ZIPs keyed by artifact ID. Reviewers can check the retained
bytes and the refusal cases offline from the repository root.

```sh
python3 -B -m unittest discover -s tests -p test_observed_security_runs.py
python3 -B -m unittest discover -s tests -p test_dependency_audit.py
```

## Historical review material

The [Netty Lz4FrameDecoder follow-up](worklogs/issue-45-netty-lz4-high-2026-11-23.md)
adds bounded source-bound investigation of `GHSA-mj4r-2hfc-f8p6` for 12
occurrences. The [High Netty Trust Manager follow-up](worklogs/issue-45-netty-trust-high-2026-11-23.md)
preserves its separate 12-occurrence evidence. The earlier [Bzip2](worklogs/issue-45-netty-bzip2-high-2026-11-22.md),
[IP-filter](worklogs/issue-45-netty-ipfilter-high-2026-11-22.md) and
[SNI](worklogs/issue-45-netty-sni-high-2026-11-22.md) follow-ups remain
separately preserved. The [current priority register](dependency-evidence/issue45-netty-lz4-high-2026-11-23/priority-register-v6.json)
links focused evidence for 154 Critical/High occurrences across 25 advisory
IDs. All 490 retained matches remain blocking; 45 High occurrences across 12
advisory IDs remain outside the focused investigations. No non-applicability or
risk acceptance is claimed.

The [2026-11-22 live follow-up](worklogs/issue-45-live-validation-2026-11-22.md) independently re-resolved and rescanned all 13 source groups. Its [Critical/High register](dependency-evidence/issue45-live-source-2026-11-22/priority-register.json) preserves source commits, audit archive identities, scopes, affected ranges and the existing dispositions. All 490 findings remain blocking; no new risk acceptance or dependency fix is asserted.

The [2026-11-21 exact-source finding index](dependency-evidence/issue45-exact-source-2026-11-21-v2/finding-index.json), [source-bound critical/high investigation](worklogs/issue-45-critical-reachability-2026-11-21.md), and [structured disposition evidence](dependency-evidence/critical-reachability-2026-11-21/source-bound-dispositions-2026-11-21.json) preserve candidate and integrated scans separately. All 385 candidate and 105 integrated matches remain failing. New component and pipeline evidence does not remove a scanner occurrence, authorize risk acceptance, or provide release clearance.

The [November 15 Netty review](dependency-evidence/netty-high-review-2026-11-15.json)
records two high-severity advisories and 28 separately source-scoped occurrences,
including candidate, integrated and unmerged-proposal observations. Remediation
is proposed as upstream-dependent, while applicability and reachability remain
under investigation. All scanner matches continue to fail; no risk is accepted.

Reviewed 2026-11-04. The [structured ledger](security-advisories.json) is the comparison source of truth. Each key is `group|canonical Maven purl|OSV ID`; scopes distinguish Gradle resolution and each runtime manifest. Aliases are preserved rather than counted as separate advisories. Raw OSV records, including severity vectors, complete affected ranges and references, are stored once under `advisories` in that file. [Inventory evidence](dependency-evidence/) binds each source SHA and hash-verified game manifest.

## Historical disposition and release policy

Current matches remain unresolved. The 26.2 runtime-only `netty-handler` 4.2.15.Final occurrence of GHSA-c4c3-7fpv-j4q5 is classified **Upstream-dependent** for remediation; the other records remain **Further investigation**. Reachability of the critical occurrence is still unproven and it remains failing. None is a verified non-applicability determination or an accepted risk. No game-library overrides were applied. The ledger distinguishes Fixed, Actionable, Upstream-dependent, Not applicable, Risk accepted, Further investigation, and Resolved upstream. Risk acceptance requires an identified independent decision and reference. A reviewed record does not authorize release.

There is no repository SECURITY.md. Supported surfaces are the client-only Fabric mod and the published compatibility groups; source evidence is each branch's `build.gradle`, Fabric metadata, `ReadableMapSurface.java`, and `ReadableMapLayerMixin.java`. Those classes render maps using game APIs and contain no direct HTTP, TLS, logging-layout, native deserialization, or LZ4 entry point. This limits the mod-specific claim but does not prove that the hosting Minecraft process cannot reach an affected feature. Dependency origin is established by version manifests, not merely snapshot `relationship: direct`. Game libraries can run both in installed clients and development runs; the build does not bundle them.

The [historical-game logging survey and critical disposition record](dependency-evidence/log4j-default-launcher-2026-11-14/) adds version-bound launcher configuration evidence and records 18 candidate remediation classifications; none changes the failing security gate.

## Source-bound critical and focused high evidence — 2026-11-21

The initial 2026-11-21 source-bound snapshot covered 22 Critical and 23 focused High occurrences. Its source reports and checksums remain preserved.

## Jackson runtime reachability follow-up — 2026-11-22

The [updated source-bound record](dependency-evidence/critical-reachability-2026-11-21/source-bound-dispositions-2026-11-21.json) adds exact Mojang metadata, Minecraft client and Log4j artifact identities, client call-path observations, MSAL bytecode scans, and bounded parser probes for seven Jackson High advisories. The [Jackson/MSAL and Log4j analysis](dependency-evidence/critical-reachability-2026-11-21/jackson-msal-runtime-reachability-2026-11-22.json) binds 21 occurrences to candidate source SHAs. The current focused record covers 22 Critical and 44 High occurrences; all 66 remain blocking. The full inventory remains 490 failing occurrences. No finding is Fixed, Not applicable, or Risk accepted.

The vanilla integrated server returns `TextFilter.DUMMY`; the optional dedicated-server text-filter path can reach MSAL Jackson parsing when configured. Log4j Core also exposes Jackson-backed parser and JSON-configuration APIs, although Mojang's captured default client XML does not select them. The report records unresolved custom-launcher and third-party-mod paths. No mod-controlled upgrade exists and no Minecraft-managed library was overridden.

The additional [Commons Compress reachability record](dependency-evidence/critical-reachability-2026-11-21/commons-compress-reachability-2026-11-21.json) traces the vulnerable `TarArchiveInputStream` path through Mojang's Realms runtime library for Minecraft 1.14–1.14.3, and through the client binary for 1.14.4–1.17.1. The optional download action receives a Realms API-provided archive, but exploit-specific TAR header control has not been established. Related 7z and ZIP API searches found no direct vanilla call sites; those findings remain blocking because the inspection is not a full call graph and does not include arbitrary mods.

Netty 4.1.77.Final through 4.1.118.Final and 4.2.7.Final through 4.2.16.Final findings remain game-managed. Vulnerable component behavior was reproduced for representative exact versions, while source-bound game inspection found no first-party SNI handler and traced an optional management-server HTTP pipeline. The default-disabled service and API-key check narrow those paths but do not exclude other launchers or mods. The [Log4j chat-path record](dependency-evidence/critical-reachability-2026-11-21/log4j-chat-input-reachability-2026-11-21.json) traces remote chat packets through the 1.14.4 and 1.17.1 clients to the `[CHAT]` logger. Mojang version metadata supplies the external logging argument; the tested external XML did not invoke lookups. The historical Log4j 2.14.1 probe used the **1.18.1** embedded XML, so its synthetic JNDI calls are representative rather than a test of the exact 1.17.1 XML. The [configuration attribution correction](dependency-evidence/critical-reachability-2026-11-21/issue45-review-2026-11-22/log4j-configuration-attribution.json) preserves that distinction. Runtime launcher arguments and classpaths remain unverified, so the affected Log4j findings stay blocking. LZ4 native extraction is traced from region-file code to the affected constructor; the shared-temporary-directory race and real-world trigger conditions remain untested. Upstream updates or further host-specific evidence are still required.

## Guava deserialization reachability follow-up — 2026-11-22

The [Guava investigation](dependency-evidence/critical-reachability-2026-11-21/guava-deserialization-reachability-2026-11-22.json) binds 16 High occurrences across 13 source groups and 48 Minecraft versions. The advisory's affected range is `>= 4.0, <= 33.7.1`, with Guava 33.7.2 as the first fixed release. An isolated 64 MiB probe reproduced allocation exhaustion for affected classes and verified bounded behavior on 33.7.2. Exact scans cover 48 official client jars and 655 runtime libraries; vanilla client packet-decoder traces were also captured for 1.14.4, 1.21.10, and 26.3. These observations do not cover arbitrary mods, launchers, agents, or reflective paths. Every Guava occurrence remains **Further investigation** and release-blocking because Minecraft supplies the dependency and supported modded runtime reachability is unresolved.

The focused record now covers 22 Critical and 60 High occurrences; all 82 remain blocking. The complete candidate/integrated inventory remains 490 failing occurrences. No finding is cleared or accepted by the Guava investigation.


## LZ4 runtime reachability follow-up — 2026-11-22

The [source-bound LZ4 investigation](dependency-evidence/critical-reachability-2026-11-21/lz4-reachability-2026-11-22.json) covers `GHSA-cmp6-m4wj-q63q` (6 High occurrences), `GHSA-vqf4-7m7x-wgfc` (5), and the existing `GHSA-mcr4-qmvw-px4g` (8). These rows overlap and do not represent 19 independent vulnerabilities. Exact scans cover 19 Minecraft clients across eight source groups. The vanilla region-file path reads the per-chunk compression id and can construct `LZ4BlockInputStream`; a local imported world is a plausible input. Representative vanilla network chunk packet paths are separate. The component probe reproduced CMP6 behavior in affected Java decompressor variants and verified the upstream-fixed 1.10.1 and 1.11.4 behavior. Hosted Linux and Windows probe jobs passed on PR commit `a800917` ([run 44977010612](https://github.com/skyRolly/third-person-readable-maps/actions/runs/44977010612)); macOS remains untested. Native extraction was observed in vulnerable artifacts, but the shared-temp race and a game-level malformed region file were not tested.

All 19 LZ4 advisory occurrences remain **Further investigation**, failing, and release-blocking because Minecraft owns the runtime libraries and no game-side fix or complete exploit/mitigation test is available. Eleven newly source-bound High occurrences bring the focused set to 22 Critical and 71 High (93 total); the full inventory remains 490 failing occurrences. No risk is accepted or clearance claimed.

## Additional static evidence

[Runtime feature evidence](dependency-evidence/runtime-features.json) preserves the earlier six-client survey. The new source-bound inspection covers the official client binaries and 557 non-Netty game-library artifacts. It confirms `RegionFileVersion` constructs `LZ4BlockInputStream(InputStream)` and records the actual native-load path; this does not exhaust reflective paths or prove a remote multiplayer input path. Mojang's `LegacyXMLLayout` implementation is now inspected and its exact default configuration was exercised with local harmless markers. Netty and Log4j component tests reproduced vulnerable behavior only in isolated harnesses; there was no full Minecraft exploit test. None of these observations justifies a game-wide Not applicable disposition. Specific evidence and remaining proof gaps are linked from every new source-bound record.

The [final-source November 14 scans](dependency-evidence/osv-rescan-2026-11-14/final-proposals/) include fresh proposal inventories and preserve the integrated-source distinction.

## Current counts

| Group | Gradle packages | Runtime packages per version | Affected package/version pairs across scopes | Advisory/package/version/group matches | Unique advisories |
| --- | ---: | --- | ---: | ---: | ---: |
| 1.21.11 | 86 | 1.21.11: 53 | 10 | 41 | 40 |
| 26.1-26.2 | 84 | 26.1: 53; 26.1.1: 53; 26.1.2: 53; 26.2: 57 | 15 | 53 | 39 |
| 26.3 | 86 | 26.3: 56 | 5 | 11 | 11 |

The historical scanner ledger records 40 unique advisories and 105 integrated advisory/package/version/group combinations: 104 as further investigation and one as upstream-dependent remediation. The later proposed Netty dispositions above are separate, pending review and do not change scanner outcomes. Fixed: 0; verified direct compatible fixes: 0; formal risk acceptances: 0. All runtime-owned matches need upstream coordination if applicable. Native binaries, non-Maven advisories and unrepresented build-plugin dependencies remain coverage gaps.

The earlier 1.21.11 report counted 85 snapshot packages; the recovered hosted snapshot has 86, including `org.gradle/gradle-core@9.8.2`. The affected-package count remains 10. This correction does not erase the historical report. Runtime inventories include all listed platform variants and normalize classifier variants to a Maven advisory package.

## Individual investigations

### GHSA-343h-94h5-c4wr

yawkat LZ4 Java: LZ4BlockInputStream with stopOnEmptyBlock=false recurses once per empty block, causing StackOverflowError

Aliases: CVE-2026-106449. Severity: **LOW**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L.

[OSV](https://osv.dev/vulnerability/GHSA-343h-94h5-c4wr) · [GitHub advisory](https://github.com/advisories/GHSA-343h-94h5-c4wr)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `at.yawk.lz4:lz4-java`: introduced 0; fixed 1.11.4.
- `org.lz4:lz4-java`: introduced 0; last_affected 1.8.1.

**Disposition: Further investigation.** Trace game LZ4BlockInputStream construction and stopOnEmptyBlock=false with attacker-controlled concatenated blocks. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `at.yawk.lz4/lz4-java@1.8.1` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2, runtime/26.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2, 26.2; game-supplied client runtime and development classpath |
| 26.3 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-38f8-5428-x5cv

Netty vulnerable to HTTP Request Smuggling due to malformed Transfer-Encoding

Aliases: CVE-2026-42585. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-38f8-5428-x5cv) · [GitHub advisory](https://github.com/advisories/GHSA-38f8-5428-x5cv)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Alpha1; fixed 4.2.13.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.133.Final.

**Disposition: Further investigation.** Trace HTTP Transfer-Encoding parsing across game HTTP clients/servers and any intermediaries. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-3pxv-7cmr-fjr4

Apache Log4j Core: Silent log event loss in XmlLayout due to unescaped XML 1.0 forbidden characters

Aliases: CVE-2026-34480. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-3pxv-7cmr-fjr4) · [GitHub advisory](https://github.com/advisories/GHSA-3pxv-7cmr-fjr4)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `org.apache.logging.log4j:log4j-core`: introduced 2.0-alpha1; fixed 2.25.4.
- `org.apache.logging.log4j:log4j-core`: introduced 3.0.0-alpha1; last_affected 3.0.0-beta3.

**Disposition: Further investigation.** Inspect installed logging configuration for XmlLayout and attacker-controlled forbidden XML characters. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-3qp7-7mw8-wx86

Netty has an IPv6 Subnet Filter Bypass via Incorrect Comparator Masking

Aliases: CVE-2026-44249. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H.

[OSV](https://osv.dev/vulnerability/GHSA-3qp7-7mw8-wx86) · [GitHub advisory](https://github.com/advisories/GHSA-3qp7-7mw8-wx86)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-handler`: introduced 4.2.0.Final; fixed 4.2.15.Final.
- `io.netty:netty-handler`: introduced 0; fixed 4.1.135.Final.

**Disposition: Further investigation.** Determine use of IPv6 subnet filters as a security boundary and whether comparator masking bypass is reachable. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-445c-vh5m-36rj

Apache Log4j Core: log injection in `Rfc5424Layout` due to silent configuration incompatibility

Aliases: CVE-2026-34478. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-445c-vh5m-36rj) · [GitHub advisory](https://github.com/advisories/GHSA-445c-vh5m-36rj)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `org.apache.logging.log4j:log4j-core`: introduced 2.21.0; fixed 2.25.4.
- `org.apache.logging.log4j:log4j-core`: introduced 3.0.0-beta1; last_affected 3.0.0-beta3.

**Disposition: Further investigation.** Inspect Rfc5424Layout and escapeNewLine/configuration combinations with attacker-controlled logs. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-4mp9-239f-g9hg

Netty: WebSockets V07/V08 handshaker missing Connection/Upgrade validation

Aliases: CVE-2026-59898. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-4mp9-239f-g9hg) · [GitHub advisory](https://github.com/advisories/GHSA-4mp9-239f-g9hg)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Final; fixed 4.2.16.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.136.Final.

**Disposition: Further investigation.** Determine whether WebSocket V07/V08 server handshakers process untrusted upgrades. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.15.Final` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-4v53-57pg-c464

yawkat LZ4 Java: LZ4BlockInputStream allocates an unvalidated compressed length from the stream header

Aliases: CVE-2026-106452. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L.

[OSV](https://osv.dev/vulnerability/GHSA-4v53-57pg-c464) · [GitHub advisory](https://github.com/advisories/GHSA-4v53-57pg-c464)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `at.yawk.lz4:lz4-java`: introduced 0; fixed 1.11.2.
- `org.lz4:lz4-java`: introduced 0; last_affected 1.8.1.

**Disposition: Further investigation.** Trace untrusted LZ4Block stream compressed-length validation and caller allocation limits. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `at.yawk.lz4/lz4-java@1.8.1` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2, runtime/26.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2, 26.2; game-supplied client runtime and development classpath |
| 26.3 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-558v-64gr-wgg4

Netty: [Bzip2Decoder] Infinite Loop in RLE State Machine Leads to Event-Loop Thread Hang

Aliases: CVE-2026-59901. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-558v-64gr-wgg4) · [GitHub advisory](https://github.com/advisories/GHSA-558v-64gr-wgg4)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-compression`: introduced 4.2.0.Final; fixed 4.2.16.Final.
- `io.netty:netty-codec`: introduced 0; fixed 4.1.136.Final.

**Disposition: Further investigation.** Identify Bzip2Decoder use in game network pipelines and whether untrusted RLE state can hang the event loop. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-compression@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-compression@4.2.15.Final` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-compression@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-57rv-r2g8-2cj3

Netty has HttpClientCodec response desynchronization

Aliases: CVE-2026-42584. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L.

[OSV](https://osv.dev/vulnerability/GHSA-57rv-r2g8-2cj3) · [GitHub advisory](https://github.com/advisories/GHSA-57rv-r2g8-2cj3)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Alpha1; fixed 4.2.13.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.133.Final.

**Disposition: Further investigation.** Trace HttpClientCodec response parsing of untrusted HTTP responses and connection reuse. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-6cqp-g7gg-8hr5

Netty: Security Control Bypass via CORS Short-Circuit Failure

Aliases: CVE-2026-56746. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-6cqp-g7gg-8hr5) · [GitHub advisory](https://github.com/advisories/GHSA-6cqp-g7gg-8hr5)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Final; fixed 4.2.16.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.136.Final.

**Disposition: Further investigation.** Determine whether a game HTTP server relies on CorsHandler short-circuit denial for authorization. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.15.Final` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-6cx8-rjf8-pr8g

yawkat LZ4 Java: LZ4DecompressorWithLength allocates the unvalidated size from the 4-byte length header, so a 5-byte input triggers a 1 GiB allocation and OutOfMemoryError

Aliases: CVE-2026-106453. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L.

[OSV](https://osv.dev/vulnerability/GHSA-6cx8-rjf8-pr8g) · [GitHub advisory](https://github.com/advisories/GHSA-6cx8-rjf8-pr8g)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `at.yawk.lz4:lz4-java`: introduced 0; fixed 1.11.2.
- `org.lz4:lz4-java`: introduced 0; last_affected 1.8.1.

**Disposition: Further investigation.** Determine whether the game uses LZ4DecompressorWithLength on attacker-controlled lengths. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `at.yawk.lz4/lz4-java@1.8.1` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2, runtime/26.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2, 26.2; game-supplied client runtime and development classpath |
| 26.3 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-6hg6-v5c8-fphq

Apache Log4j Core: `verifyHostName` attribute silently ignored in TLS configuration

Aliases: CVE-2026-34477. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:L/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-6hg6-v5c8-fphq) · [GitHub advisory](https://github.com/advisories/GHSA-6hg6-v5c8-fphq)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `org.apache.logging.log4j:log4j-core`: introduced 2.12.0; fixed 2.25.4.
- `org.apache.logging.log4j:log4j-core`: introduced 3.0.0-alpha1; last_affected 3.0.0-beta3.

**Disposition: Further investigation.** Inspect logging TLS configuration and reliance on verifyHostName; identify network appenders. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-6jqx-86gh-f27w

Netty SPDY SETTINGS frame count materializes unbounded settings map

Aliases: CVE-2026-55831. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H.

[OSV](https://osv.dev/vulnerability/GHSA-6jqx-86gh-f27w) · [GitHub advisory](https://github.com/advisories/GHSA-6jqx-86gh-f27w)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Final; fixed 4.2.16.Final.
- `io.netty:netty-codec-http`: introduced 4.1.0.Final; fixed 4.1.136.Final.

**Disposition: Further investigation.** Determine whether SPDY SETTINGS decoding processes untrusted frame counts. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.15.Final` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-84h7-rjj3-6jx4

Netty has a CRLF Injection vulnerability in io.netty.handler.codec.http.HttpRequestEncoder

Aliases: CVE-2025-67735. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-84h7-rjj3-6jx4) · [GitHub advisory](https://github.com/advisories/GHSA-84h7-rjj3-6jx4)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Alpha1; fixed 4.2.8.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.129.Final.

**Disposition: Further investigation.** Trace attacker-controlled method/URI values into HttpRequestEncoder without CRLF validation. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-8c42-7qj2-3j46

Netty Vulnerable to Cache Poisoning and Information Disclosure via CORS Vary Header Overwrite

Aliases: CVE-2026-59903. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-8c42-7qj2-3j46) · [GitHub advisory](https://github.com/advisories/GHSA-8c42-7qj2-3j46)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Final; fixed 4.2.17.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.137.Final.

**Disposition: Further investigation.** Identify CorsHandler Vary-header overwrite with shared caches and sensitive responses. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.15.Final` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |
| 26.3 | `io.netty/netty-codec-http@4.2.16.Final` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-c4c3-7fpv-j4q5

Netty: SNI Routing Bypass via Fragmented TLS ClientHello Causing Fallback to Default SslContext

Aliases: CVE-2026-75595. Severity: **CRITICAL**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-c4c3-7fpv-j4q5) · [GitHub advisory](https://github.com/advisories/GHSA-c4c3-7fpv-j4q5)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-handler`: introduced 4.2.0.Final; fixed 4.2.17.Final.
- `io.netty:netty-handler`: introduced 0; fixed 4.1.137.Final.

**Disposition:** The `26.2` runtime-only `netty-handler` 4.2.15.Final occurrence remains **Upstream-dependent** for remediation; all other source occurrences remain **Further investigation**. The new [source-bound critical investigation](dependency-evidence/critical-reachability-2026-11-21/source-bound-dispositions-2026-11-21.json) verifies all 14 exact Netty package occurrences and their hashes. Representative affected and fixed Netty handlers were exercised with a fragmented ClientHello. The inspected Mojang clients have no direct SNI handler reference; the optional management JSON-RPC path uses TLS without SNI, is disabled by default, and applies API-key authentication when enabled. This does not exclude runtime-added handlers, launchers, reflection, or other mods and does not reproduce an authentication bypass. The upstream fixed endpoints are 4.1.137.Final and 4.2.17.Final. Every occurrence remains failing and release-blocking; no risk is accepted.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-handler@4.2.15.Final` | runtime/26.2 | Minecraft 26.2 runtime manifest; the recorded Gradle inventory does not contain this version |
| 26.1-26.2 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |
| 26.3 | `io.netty/netty-handler@4.2.16.Final` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-c653-97m9-rcg9

Netty: Wrapping plain trust manager silently disables hostname verification

Aliases: CVE-2026-50010. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-c653-97m9-rcg9) · [GitHub advisory](https://github.com/advisories/GHSA-c653-97m9-rcg9)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-handler`: introduced 4.2.0.Final; fixed 4.2.15.Final.
- `io.netty:netty-handler`: introduced 0; fixed 4.1.135.Final.

**Disposition: Further investigation.** Trace wrapping of plain trust managers and expected hostname verification in game HTTP/TLS clients. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-cmp6-m4wj-q63q

yawkat LZ4 Java has a possible information leak in Java safe decompressor

Aliases: CVE-2025-66566. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-cmp6-m4wj-q63q) · [GitHub advisory](https://github.com/advisories/GHSA-cmp6-m4wj-q63q)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `at.yawk.lz4:lz4-java`: introduced 0; fixed 1.10.1.
- `org.lz4:lz4-java`: introduced 0; last_affected 1.8.1.
- `org.lz4:lz4-pure-java`: introduced 0; last_affected 1.8.1.
- `net.jpountz.lz4:lz4`: introduced 0; last_affected 1.8.1.

**Disposition: Further investigation.** Identify Java versus JNI decompressor selection and reuse/zeroing of destination buffers for untrusted input. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `at.yawk.lz4/lz4-java@1.8.1` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-f6hv-jmp6-3vwv

Netty: HttpContentDecompressor maxAllocation bypass when Content-Encoding set to br/zstd/snappy leads to decompression bomb DoS

Aliases: CVE-2026-42587. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H.

[OSV](https://osv.dev/vulnerability/GHSA-f6hv-jmp6-3vwv) · [GitHub advisory](https://github.com/advisories/GHSA-f6hv-jmp6-3vwv)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Alpha1; fixed 4.2.13.Final.
- `io.netty:netty-codec-http2`: introduced 4.2.0.Alpha1; fixed 4.2.13.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.133.Final.
- `io.netty:netty-codec-http2`: introduced 0; fixed 4.1.133.Final.

**Disposition: Further investigation.** Identify HttpContentDecompressor with br/zstd/snappy and effective expansion limits on untrusted content. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-fccg-mwvh-qqg4

Netty: Fragmented ClientHello records trigger quadratic pre-handshake reassembly in default SNI parsing

Aliases: CVE-2026-75596. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-fccg-mwvh-qqg4) · [GitHub advisory](https://github.com/advisories/GHSA-fccg-mwvh-qqg4)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-handler`: introduced 4.2.0.Final; fixed 4.2.17.Final.
- `io.netty:netty-handler`: introduced 0; fixed 4.1.137.Final.

**Disposition: Further investigation.** Determine server-side SNI parsing reachability and pre-handshake fragmentation/reassembly limits. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-handler@4.2.15.Final` | runtime/26.2 | Minecraft 26.2 runtime manifest; the recorded Gradle inventory does not contain this version |
| 26.1-26.2 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |
| 26.3 | `io.netty/netty-handler@4.2.16.Final` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-gcjf-9mgh-3p7g

Netty: CRLF Injection via Multipart Filename in Netty HttpPostRequestEncoder

Aliases: CVE-2026-59921. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-gcjf-9mgh-3p7g) · [GitHub advisory](https://github.com/advisories/GHSA-gcjf-9mgh-3p7g)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Final; fixed 4.2.16.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.136.Final.

**Disposition: Further investigation.** Trace untrusted multipart filenames into HttpPostRequestEncoder. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.15.Final` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-gm45-99xc-r7wv

yawkat LZ4 Java: LZ4FrameInputStream reallocates block buffers for every frame, allowing CPU and GC amplification from small inputs

Aliases: CVE-2026-106450. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L.

[OSV](https://osv.dev/vulnerability/GHSA-gm45-99xc-r7wv) · [GitHub advisory](https://github.com/advisories/GHSA-gm45-99xc-r7wv)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `at.yawk.lz4:lz4-java`: introduced 0; fixed 1.11.4.
- `org.lz4:lz4-java`: introduced 0; last_affected 1.8.1.

**Disposition: Further investigation.** Trace repeated LZ4FrameInputStream frames from untrusted input and aggregate CPU/allocation limits. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `at.yawk.lz4/lz4-java@1.8.1` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2, runtime/26.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2, 26.2; game-supplied client runtime and development classpath |
| 26.3 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-h383-gmxw-35v2

Apache Log4j 1 to Log4j 2 bridge: silent log event loss in Log4j1XmlLayout due to unescaped XML 1.0 forbidden characters

Aliases: CVE-2026-34479. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-h383-gmxw-35v2) · [GitHub advisory](https://github.com/advisories/GHSA-h383-gmxw-35v2)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `org.apache.logging.log4j:log4j-core`: introduced 2.7; fixed 2.25.4.
- `org.apache.logging.log4j:log4j-core`: introduced 3.0.0-beta1; last_affected 3.0.0-beta2.

**Disposition: Further investigation.** Determine use of Log4j1XmlLayout bridge and attacker-controlled forbidden XML characters. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-hvcg-qmg6-jm4c

Netty: HttpObjectDecoder skips arbitrary initial control characters when only initial CRLF characters are permitted

Aliases: CVE-2026-50020. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-hvcg-qmg6-jm4c) · [GitHub advisory](https://github.com/advisories/GHSA-hvcg-qmg6-jm4c)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Final; fixed 4.2.15.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.135.Final.

**Disposition: Further investigation.** Trace HTTP start-line control-character handling and intermediaries with different parsing. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-jppx-w49h-x2qq

Netty: [SpdyHttpDecoder] ByteBuf Reference Leak on RST_STREAM Leads to Native Memory Exhaustion

Aliases: CVE-2026-56745. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-jppx-w49h-x2qq) · [GitHub advisory](https://github.com/advisories/GHSA-jppx-w49h-x2qq)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Final; fixed 4.2.16.Final.
- `io.netty:netty-codec-http`: introduced 4.1.0.Final; fixed 4.1.136.Final.

**Disposition: Further investigation.** Identify SpdyHttpDecoder RST_STREAM handling and buffer lifetime for untrusted streams. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.15.Final` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-m4cv-j2px-7723

Netty vulnerable to HTTP Request Smuggling due to incorrect chunk size parsing

Aliases: CVE-2026-42580. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:L.

[OSV](https://osv.dev/vulnerability/GHSA-m4cv-j2px-7723) · [GitHub advisory](https://github.com/advisories/GHSA-m4cv-j2px-7723)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Alpha1; fixed 4.2.13.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.133.Final.

**Disposition: Further investigation.** Trace HTTP chunk-size parsing and intermediary disagreement for request smuggling. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-mcr4-qmvw-px4g

yawkat LZ4 Java: Native library extraction to a shared temporary directory is vulnerable to file replacement by another local user

Aliases: CVE-2026-106451. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:L/AC:H/AT:P/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-mcr4-qmvw-px4g) · [GitHub advisory](https://github.com/advisories/GHSA-mcr4-qmvw-px4g)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `at.yawk.lz4:lz4-java`: introduced 0; fixed 1.11.4.
- `org.lz4:lz4-java`: introduced 1.7.0; last_affected 1.8.1.

**Disposition: Further investigation.** The new source-bound investigation traces Minecraft region-file decoding into `LZ4BlockInputStream` and confirms native extraction for the recorded 1.8.0, 1.8.1, and 1.10.1 artifacts. An isolated fixed 1.11.4 comparison avoids the observed lock-file pattern. The local shared-temp race, real-world trigger conditions, and supported-launcher `java.io.tmpdir` settings remain untested. The dependencies are game-managed; request a compatible upstream fix and do not override them in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `at.yawk.lz4/lz4-java@1.8.1` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2, runtime/26.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2, 26.2; game-supplied client runtime and development classpath |
| 26.3 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-mj4r-2hfc-f8p6

Netty Lz4FrameDecoder is vulnerable to resource exhaustion 

Aliases: CVE-2026-42583. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H.

[OSV](https://osv.dev/vulnerability/GHSA-mj4r-2hfc-f8p6) · [GitHub advisory](https://github.com/advisories/GHSA-mj4r-2hfc-f8p6)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-compression`: introduced 0; fixed 4.2.13.Final.
- `io.netty:netty-codec`: introduced 0; fixed 4.1.133.Final.

**Disposition: Further investigation.** Identify Lz4FrameDecoder use, attacker-controlled decompressedLength and aggregate/per-channel memory limits. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-compression@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-compression@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-mvh2-crg5-v77c

Netty SPDY zlib header block continues decoded expansion after maxHeaderSize truncation

Aliases: CVE-2026-55833. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H.

[OSV](https://osv.dev/vulnerability/GHSA-mvh2-crg5-v77c) · [GitHub advisory](https://github.com/advisories/GHSA-mvh2-crg5-v77c)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Final; fixed 4.2.16.Final.
- `io.netty:netty-codec-http`: introduced 4.1.0.Final; fixed 4.1.136.Final.

**Disposition: Further investigation.** Identify SPDY zlib header decoding and expansion after maxHeaderSize truncation. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.15.Final` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-pwqr-wmgm-9rr8

Netty: HTTP Request Smuggling via Chunked Extension Quoted-String Parsing

Aliases: CVE-2026-33870. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-pwqr-wmgm-9rr8) · [GitHub advisory](https://github.com/advisories/GHSA-pwqr-wmgm-9rr8)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.132.Final.
- `io.netty:netty-codec-http`: introduced 4.2.0.Alpha1; fixed 4.2.10.Final.

**Disposition: Further investigation.** The source-bound local `EmbeddedChannel` test reproduced the malformed-framing differential for affected 4.1.118.Final and 4.2.7.Final and rejected it with tested fixed releases. Minecraft's optional management server contains `HttpServerCodec`, defaults disabled, and checks an API key when enabled. No real game server or intermediary was tested, so request-smuggling reachability is unproven. The dependency is Minecraft-managed; no override was applied.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-q4f6-jm68-57ww

Netty: [HttpContentEncoder] Unbounded Per-Connection Queue Growth via HTTP/1.1 Pipelining Leads to Denial of Service

Aliases: CVE-2026-59899. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-q4f6-jm68-57ww) · [GitHub advisory](https://github.com/advisories/GHSA-q4f6-jm68-57ww)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Final; fixed 4.2.16.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.136.Final.

**Disposition: Further investigation.** Determine HttpContentEncoder use with HTTP/1.1 pipelining and per-connection queue limits. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.15.Final` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-qv9r-c865-cp47

Apache Log4j API: Improper encoding of non-finite floating-point values during MapMessage JSON serialization

Aliases: CVE-2026-49844. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-qv9r-c865-cp47) · [GitHub advisory](https://github.com/advisories/GHSA-qv9r-c865-cp47)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `org.apache.logging.log4j:log4j-api`: introduced 2.13.1; fixed 2.25.5.
- `org.apache.logging.log4j:log4j-api`: introduced 2.26.0; fixed 2.26.1.

**Disposition: Further investigation.** Determine JsonTemplateLayout/MapMessage JSON formatting of attacker-controlled NaN/Infinity values. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `org.apache.logging.log4j/log4j-api@2.25.2` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `org.apache.logging.log4j/log4j-api@2.25.2` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `org.apache.logging.log4j/log4j-api@2.26.0` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.3 | `org.apache.logging.log4j/log4j-api@2.26.0` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-rwm7-x88c-3g2p

Netty epoll transport denial of service via RST on half-closed TCP connection

Aliases: CVE-2026-42577. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H.

[OSV](https://osv.dev/vulnerability/GHSA-rwm7-x88c-3g2p) · [GitHub advisory](https://github.com/advisories/GHSA-rwm7-x88c-3g2p)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-transport-classes-epoll`: introduced 4.2.0.Final; fixed 4.2.13.Final.

**Disposition: Further investigation.** Verify epoll half-closure configuration and reachability of peer RST on half-closed TCP connections. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-transport-classes-epoll@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-transport-classes-epoll@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-v8h7-rr48-vmmv

Netty: Start-Line Injection in DefaultHttpRequest.setUri() Allows HTTP Request Smuggling and RTSP Request Injection

Aliases: CVE-2026-41417. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-v8h7-rr48-vmmv) · [GitHub advisory](https://github.com/advisories/GHSA-v8h7-rr48-vmmv)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.133.Final.
- `io.netty:netty-codec-http`: introduced 4.2.0.Alpha1; fixed 4.2.13.Final.

**Disposition: Further investigation.** Trace untrusted URI input into DefaultHttpRequest.setUri and HTTP/RTSP encoding. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-vc5p-v9hr-52mj

Apache Log4j does not verify the TLS hostname in its Socket Appender

Aliases: CVE-2025-68161. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V4 CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:L/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-vc5p-v9hr-52mj) · [GitHub advisory](https://github.com/advisories/GHSA-vc5p-v9hr-52mj)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `org.apache.logging.log4j:log4j-core`: introduced 2.0-beta9; fixed 2.25.3.

**Disposition: Further investigation.** Determine TLS SocketAppender use and required endpoint hostname authentication. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `org.apache.logging.log4j/log4j-core@2.25.2` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-w573-9ffj-6ff9

Netty: Unix-socket fd receive leaks descriptors when peer sends two at once

Aliases: CVE-2026-45536. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L.

[OSV](https://osv.dev/vulnerability/GHSA-w573-9ffj-6ff9) · [GitHub advisory](https://github.com/advisories/GHSA-w573-9ffj-6ff9)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-transport-native-epoll`: introduced 4.2.0.Final; fixed 4.2.15.Final.
- `io.netty:netty-transport-native-kqueue`: introduced 4.2.0.Final; fixed 4.2.15.Final.
- `io.netty:netty-transport-native-kqueue`: introduced 0; fixed 4.1.135.Final.
- `io.netty:netty-transport-native-epoll`: introduced 0; fixed 4.1.135.Final.

**Disposition: Further investigation.** Determine use of Epoll/KQueue DomainSocketChannel with non-default FILE_DESCRIPTORS mode and a less-trusted local peer. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-transport-native-epoll@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 1.21.11 | `io.netty/netty-transport-native-kqueue@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-transport-native-epoll@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-transport-native-kqueue@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-x4gw-5cx5-pgmh

Netty: SNI handler pre-allocates up to 16 MiB from nine attacker bytes

Aliases: CVE-2026-45416. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H.

[OSV](https://osv.dev/vulnerability/GHSA-x4gw-5cx5-pgmh) · [GitHub advisory](https://github.com/advisories/GHSA-x4gw-5cx5-pgmh)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-handler`: introduced 4.2.0.Final; fixed 4.2.15.Final.
- `io.netty:netty-handler`: introduced 0; fixed 4.1.135.Final.

**Disposition: Further investigation.** Determine server-side SNI handler reachability and untrusted ClientHello length allocation limits. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-handler@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-xx22-p4ch-683r

LZ4 Java: Native XXHash implementations can crash the JVM when passed invalid byte array ranges

Aliases: CVE-2026-59949. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:H.

[OSV](https://osv.dev/vulnerability/GHSA-xx22-p4ch-683r) · [GitHub advisory](https://github.com/advisories/GHSA-xx22-p4ch-683r)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `at.yawk.lz4:lz4-java`: introduced 0; fixed 1.11.1.
- `org.lz4:lz4-java`: introduced 0; last_affected 1.8.1.

**Disposition: Further investigation.** Determine whether invalid byte-array ranges can reach native XXHash from less-trusted callers. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `at.yawk.lz4/lz4-java@1.8.1` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2, runtime/26.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2, 26.2; game-supplied client runtime and development classpath |
| 26.3 | `at.yawk.lz4/lz4-java@1.10.1` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-xxph-c9ww-hj94

Google Guava: CompactHashMap/CompactHashSet/MapMakerInternalMap deserialization triggers uncontrolled memory allocation

Aliases: CVE-2026-102554. Severity: **HIGH**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H; CVSS_V4 CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N.

[OSV](https://osv.dev/vulnerability/GHSA-xxph-c9ww-hj94) · [GitHub advisory](https://github.com/advisories/GHSA-xxph-c9ww-hj94)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `com.google.guava:guava`: introduced 4.0; fixed 33.7.2.

**Disposition: Further investigation.** Trace native ObjectInputStream deserialization of untrusted Guava collections and serialization filters. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `com.google.guava/guava@33.5.0-jre` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `com.google.guava/guava@33.5.0-jre` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |
| 26.1-26.2 | `com.google.guava/guava@33.6.0-jre` | runtime/26.2 | Minecraft version manifests: 26.2; game-supplied client runtime and development classpath |
| 26.3 | `com.google.guava/guava@33.6.0-jre` | gradle, runtime/26.3 | Minecraft version manifests: 26.3; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.

### GHSA-xxqh-mfjm-7mv9

Netty HTTP/1.0 TE+CL Coexistence Bypasses Smuggling Sanitization

Aliases: CVE-2026-42581. Severity: **MODERATE**, GitHub-reviewed OSV record; vectors: CVSS_V3 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N.

[OSV](https://osv.dev/vulnerability/GHSA-xxqh-mfjm-7mv9) · [GitHub advisory](https://github.com/advisories/GHSA-xxqh-mfjm-7mv9)

Affected ranges and fixed endpoints (each release line is separate; a listed fix is not a compatibility approval):

- `io.netty:netty-codec-http`: introduced 4.2.0.Alpha1; fixed 4.2.13.Final.
- `io.netty:netty-codec-http`: introduced 0; fixed 4.1.133.Final.

**Disposition: Further investigation.** Identify HTTP/1.0 Transfer-Encoding plus Content-Length handling across intermediaries. If reachable, request a compatible upstream game fix; do not override game-managed libraries in the mod.

| Group | Package/version | Inventory scopes | Origin / relevance |
| --- | --- | --- | --- |
| 1.21.11 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/1.21.11 | Minecraft version manifests: 1.21.11; game-supplied client runtime and development classpath |
| 26.1-26.2 | `io.netty/netty-codec-http@4.2.7.Final` | gradle, runtime/26.1, runtime/26.1.1, runtime/26.1.2 | Minecraft version manifests: 26.1, 26.1.1, 26.1.2; game-supplied client runtime and development classpath |

Follow-up owner: repository maintainer and security reviewer. Re-evaluate before release, on changed game libraries or advisory scope, and no later than 2027-02-02. Runtime traces/configuration for the named vulnerable feature are still needed; uncertainty is not non-applicability.



## Issue #45 Commons Compress TAR follow-up — 2026-11-22

[Source-bound follow-up evidence](dependency-evidence/critical-reachability-2026-11-21/commons-compress-runtime-followup-2026-11-22.json) and [worklog](worklogs/issue-45-commons-compress-runtime-followup-2026-11-22.md) cover 12 High advisory occurrences across three legacy source groups. Exact Minecraft Realms/client bytecode reaches Commons Compress 1.8.1 through an optional gzip TAR world download. A 111-byte malformed archive reproduced `OutOfMemoryError` in the exact library under a 32 MiB heap; upstream-fixed 1.21 rejected the same input. The Realms service's acceptance of owner-controlled PAX metadata remains unverified. All four findings remain failing, release-blocking, and unaccepted; these 12 rows are already included in the 71 focused High occurrences, so inventory counts are unchanged. Hosted Linux/Windows validation passed in [run 44980595788](https://github.com/skyRolly/third-person-readable-maps/actions/runs/44980595788); both downloaded probe artifact digests and payload hashes are retained in [the hosted verification index](dependency-evidence/critical-reachability-2026-11-21/commons-compress-hosted-verification-2026-11-22.json). No game-managed library override was made.

### GHSA-c4c3-7fpv-j4q5 / CVE-2026-75595 — Netty SNI fallback follow-up (2026-11-22)

The exact official Mojang client/runtime scan covers 29 affected Minecraft versions, 612 SHA-1/size-verified JARs and 414,135 class files. It found 46 `SniHandler` strings, all inside Netty's own handler implementation, and **zero non-Netty callers or reflective name references**. Bytecode traces for 1.21.10, 1.21.11 and 26.3 show the optional TLS JSON-RPC listener belongs to `DedicatedServer`; when configured it adds a direct `SslHandler`, not `SniHandler`. The endpoint defaults off, has no SNI-selected mutual TLS gate, and uses API-key authentication. Exact builders for all eight affected Netty handler versions default to `ClientAuth.NONE`.

The stock vanilla client/integrated-server paths examined do not reach the advisory's SNI fallback. Third-party mods, custom launcher classpaths, agents and runtime pipeline changes remain unscanned, so all 14 findings remain failing and release-blocking. Minecraft supplies the affected libraries; no override or risk acceptance was made. See the [full source-bound conclusion](dependency-evidence/critical-reachability-2026-11-21/netty-sni-runtime-reachability-2026-11-22.json), [complete 29-version classpath scan](dependency-evidence/critical-reachability-2026-11-21/netty-vanilla-classpath-scan-2026-11-22.json), and [bytecode evidence index](dependency-evidence/critical-reachability-2026-11-21/netty-callpath-bytecode-index-2026-11-22.json).

## Log4j runtime reachability follow-up — 2026-11-22

The [source-bound Log4j runtime overlay](dependency-evidence/critical-reachability-2026-11-21/log4j-runtime-observations-2026-11-22.json) and [worklog](worklogs/issue-45-log4j-runtime-followup-2026-11-22.md) record Linux and Windows exact Mojang runtime matrices, retained GitHub artifacts, component probes, and the source-bound client observations. The dedicated runtime workflow [44990273341](https://github.com/skyRolly/third-person-readable-maps/actions/runs/44990273341) and related CI [44990273351](https://github.com/skyRolly/third-person-readable-maps/actions/runs/44990273351) passed. These are evidence-validation results, not vulnerability clearance.

The eight current finding-index rows for `GHSA-jfh8-c2jp-5v3q` / CVE-2021-44228, `GHSA-7rjr-3q55-vv33` / CVE-2021-45046, and `GHSA-fxph-q3j8-mv87` / CVE-2017-5645 are in three candidate source groups and use Minecraft-managed Log4j Core 2.8.1 or 2.14.1. Exact client inspection traces remote chat to the `[CHAT]` logger in tested 1.14.4 and 1.17.1 clients. The captured default XML probes leave lookup markers literal and issue no local JNDI calls; a non-default embedded fallback configuration invokes synthetic local lookups on 2.14.1. Exact JDK LDAP decoder probes accepted a harmless serialized `String` on the tested Mojang Java 8 and Java 16 runtimes, and blocked it on Java 17. No external network, LDAP server, gadget, or full-game exploit was used. For CVE-2021-45046, the tested default chat/MDC path did not activate the condition; a synthetic non-default context layout did. For CVE-2017-5645, the default XML did not configure Log4j TCP/UDP socket servers, and no direct client reference was found. Supported launcher process arguments/classpaths and arbitrary mods, agents, reflective calls, and custom logging configurations remain unverified.

All eight existing rows remain **Further investigation**, failing, and release-blocking. Apache's first fixed releases are 2.15.0, 2.16.0, and 2.8.2 for the respective advisories; Minecraft owns the affected libraries and no override was applied. A separate exact Mojang metadata check verified Log4j Core 2.17.0 for Minecraft 1.19–1.19.2 and records narrow **Not applicable** dispositions for these three IDs only. Those versions have no corresponding targeted row in the 490-record finding index, so the inventory remains 490 failing occurrences (22 Critical, 177 High); unrelated Log4j advisories and older Log4j versions remain unchanged. No risk is accepted and no release clearance is claimed.

After preserving the exact 2.17.0 JAR and correcting Windows archive path handling, the 27-case Linux/Windows matrix passed in [run 44992388625](https://github.com/skyRolly/third-person-readable-maps/actions/runs/44992388625), and all four main CI jobs passed in [run 44992388657](https://github.com/skyRolly/third-person-readable-maps/actions/runs/44992388657). The 185-test local unit suite also passed. These results validate the evidence pipeline; they do not change the eight blocking dispositions or establish complete launcher/mod reachability.

The review correction verified the 1.17.1 client XML against its exact Mojang JAR. A new [Linux and Windows runtime record](dependency-evidence/critical-reachability-2026-11-21/issue45-review-2026-11-22/exact-runtime-verification.json) uses those matching bytes and Mojang Java 16.0.1; each component probe recorded two calls to a local synthetic JNDI context. The historical 1.18.1-XML result remains preserved as representative. Neither result demonstrates a remote exploit or changes the blocking dispositions.
