# Netty native transport distribution review

Reviewed January 1, 2027 UTC for GHSA-w573-9ffj-6ff9. The original
[maintenance audit](../maintenance-audit-2027-01-01/README.md) and the
[December 31 review](../dependency-review-2026-12-31/README.md) retain
the decisions from their respective dates.

## Affected products

The 1.21.11 and 26.1-26.2 groups have one Moderate match each for
`netty-transport-native-epoll` and `netty-transport-native-kqueue` at
4.2.7.Final. They include the Gradle inventory and the runtime scopes
for 1.21.11, 26.1, 26.1.1 and 26.1.2. Both products still use the affected
version. Keep the findings visible as upstream dependencies. The project
does not supply these libraries. There is no client override or claim of
runtime safety.

The 26.2 launcher selects 4.2.15.Final, the fixed endpoint on this line.
The 26.3 launcher selects 4.2.16.Final. Neither version matched this ID
in the unified audit. Each launcher selects a consistent Netty module set.

| Package | OS rule in both distributions | Required classifiers |
| --- | --- | --- |
| netty-transport-native-epoll | allow linux only | linux-aarch_64 and linux-x86_64 |
| netty-transport-native-kqueue | allow osx only | osx-aarch_64 and osx-x86_64 |

The same rule must apply to each old and new file. Each architecture must
match independently. A Windows host has neither rule. The 23 older game
versions with a 4.1 match cannot use the 4.2 evidence. The other 19 game
versions have no matching advisory in their complete inventories. This
partitions the 48 version scopes. Group occurrences count each affected
Maven coordinate once per compatibility group.

## Source and scope

[The source archive](sources.zip) retains the previous ledger, the selection
at the handoff and six Mojang manifests. [The classifier index](classifiers.json)
covers the original 48-version inventory and 12 native JARs. The checks
include published SHA-1, file size, archive SHA-256, native member name,
file header architecture and member digest. No native code ran.

The review changes four Moderate occurrences only. The source commit,
full scoped inventory, previous audit, advisory fingerprint, severity
and review deadline remain bound. A changed source, dependency set,
advisory or scope needs fresh review. All Critical and High occurrences
remain blocking. This review grants no runtime, security or release
approval.

## Actual audit on the reviewed ledger

[Run 53075962152, attempt 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53075962152/attempts/1)
used the proposal commit `9613f2fbbd57450d27e04509402d1ff1cfbe5cbc`.
The audit program and the workflow were identical to main. This was a
read-only maintenance dispatch on the proposal branch. All Gradle tool
steps passed. All 13 jobs failed at the OSV comparison. The
[run index](run.json) binds every job to its product, graph, inventory and
[original uploads](original-uploads.zip).

| Product | Original blocking | Reviewed blocking | Findings still visible |
| --- | ---: | ---: | ---: |
| 1.21.11 | 26 | 24 | 41 |
| 26.1-26.2 | 34 | 32 | 53 |
| Other 11 groups | 285 | 285 | 396 |
| Total | 345 | 341 | 490 |

The selection changes two report references. For the other eleven groups,
only JSON object key order changed between reports. Keep the original
digests and compare the parsed data. The archive contains the bytes of
the second run independently. The source archive also retains the exact
reviewed ledger and selection, handoff monitor record, release
configuration and workflow for dated replay. The review does not supply
an observation on main or start a production operation.
