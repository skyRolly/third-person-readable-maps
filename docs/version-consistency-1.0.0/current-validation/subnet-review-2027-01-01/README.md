# Subnet rule API review on 2027-01-01 UTC

## Decision

[GHSA-3qp7-7mw8-wx86](https://github.com/netty/netty/security/advisories/GHSA-3qp7-7mw8-wx86)
names the socket address comparison in the subnet rule. The published range
includes 4.1.25.Final. The rule in the selected 4.1.25.Final distribution
has a matches method but no compareTo method. It has neither the binary
search filter nor the rule comparator. This excludes the specific API
required by this advisory in that distribution. It establishes nothing
about the correctness of other address checks.

The three 4.1.25.Final records keep their High severity, original advisory
fingerprint, scopes and identity. Only those records change disposition.
All thirteen other records for this advisory still block release. The
1.17-1.19.2 group contains both releases and retains its later match.
The decision applies to the reviewed game and Gradle inventories only.
Custom installations or a different API, provider, advisory or inventory
require another review.

## Release and archive evidence

[Netty change 10492](https://github.com/netty/netty/commit/5d27a3d0bbf763ec49d2e08893f20d37d78b1195)
introduced the binary search filter in September 2020. Its history is
strictly after the earlier release and before the later release. Both
versions have a rule class. A class-name search alone cannot decide this.

[The retained comparison](classes.json) includes the exact release
commits, source archive and declaration digests, class declarations
and embedded provider digests. The relevant Maven source files match
the tagged sources byte for byte. All 237 older and 332 later handler
classes match the reviewed aggregate. The method descriptors in the
component and aggregate were compared with javap without loading the
target classes. The later release has the expected socket address method,
binary search filter and comparator. It serves as the positive control.

[Both original launcher inventories](origins.zip) came from
[PR 288](https://github.com/skyRolly/third-person-readable-maps/pull/288).
Those jobs recorded archive hashes. The subsequent offline review joined
them to 114 distinct verified client, library and companion archives.
Each platform has 658 archive associations over 19 games, 16 using
4.1.25.Final and three using 4.1.68.Final. No second provider of the
inspected classes was found. The other 29 games do not use either
aggregate. Their direct dependencies remain under separate review.

This inspection did not call filter methods, run the client, execute
a security experiment, accept risk or authorize a release.

## Retained audit results

The [baseline audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53193160194)
and [proposed ledger audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53194103693)
both failed on dependency results. All 13 groups completed the graph
and Gradle 9.9.4 checks on both sources. Each group used the same exact
product commit before and after the review. The tool reports were clean.
Ten dependency reports are byte-identical. For the other three, the
only difference is the disposition and blocking flag of the single
identified entry per group.

[The index](index.json) binds both ledgers and selections to the
[retained inputs](inputs.zip), [previous selection](previous-selection.json)
and [original review uploads](uploads.zip). The verifier replays all
groups and checks the two platform inventories against the class evidence.
All 786 matches remain visible. The 602 blocking occurrences include 29
Critical, 305 High, 248 Moderate and 20 Low. The other matches include
172 existing upstream warnings and 12 source-specific decisions.
Every group still has unresolved findings.

~~~sh
python3 -B -m unittest discover -s tests -p test_http_format_review.py
python3 -B scripts/validate_current_evidence.py
~~~
