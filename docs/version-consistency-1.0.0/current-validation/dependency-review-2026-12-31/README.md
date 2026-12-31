# Distribution review for the 13 maintenance groups

Reviewed on 2026-12-31 UTC against 48 Minecraft manifests. This review
assigns ownership of updates. It does not establish game-process behavior,
accept risk or authorize release.

## Original outcomes

Both sets of jobs ran on the coordinator at
`ae37a690ef1c5d89ad1423831a4edb0db2176278`, attempt 1. The
[maintenance run](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53027599470/attempts/1)
reported 105 failures. The [transition run](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53027638643/attempts/1)
reported 385 unreviewed matches. Both workflows failed. The Gradle 9.9.4
tool steps passed separately. Preserve the original results and the
[earlier ledger](https://github.com/skyRolly/third-person-readable-maps/blob/5fb2905aad46d22dd049cc949268c4f293f4de93/docs/security-advisories.json).

[Source receipts](sources.json) identify the product commits, build JARs,
job URLs, archive and report digests, launcher metadata and changed advisory
fingerprints. [Decisions](decisions.csv) cover 490 group occurrences representing
243 package and advisory pairs and 89 advisory IDs. An occurrence can cover
multiple game versions. The 1,437 version links overlap.

## Checks made on each product

- Matched the original reports to the complete selected Gradle and runtime
  inventories. Checked every affected package version against its recorded
  advisory and the original launcher libraries. All 490 appear in at least
  one launcher manifest. Of these, 424 also appear in Gradle and 66 appear
  only in runtime scopes.
- Matched the 13 reviewed mod JARs to both platform build digests. Checked the
  product declarations, archive contents and Fabric dependency metadata.
  JDK 25.0.5 jdeps class analysis covered 58 classes. None directly referenced
  the checked library namespaces. No game library was bundled. Static class
  references cannot rule out reflection, indirect calls or game use.
- Kept the full historical key set. A different game carrying a fixed version
  provides an example of an upstream update. It does not establish a fix
  for the original game or justify overriding the launcher's class path.

## Archive identity

[Libraries](libraries.csv) lists the 126 distinct launcher archives used by
the reviewed package families, including classifier variants and update
examples. For each file the byte count and SHA-1 matched the selected
Minecraft manifest. SHA-256 was computed from those bytes. The local
Gradle cache provided 100 files and libraries.minecraft.net provided 26.
No library was loaded. A conditional or classified entry does not prove
installation. All 1,437 version links have at least one matching archive.

The report member in each receipt is the literal ZIP path. The ten
transition uploads use `candidate-dependency-audit.json` and the three
maintenance uploads use `dependency-audit.json`. Rechecking the outer
digest and the member digest preserves both original job outcomes.

## Priority review

The selected versions remain explicitly listed after both fingerprint changes.
Their scopes and severities are unchanged.

| Advisory | Occurrences | Decision |
| --- | ---: | --- |
| GHSA-xxph-c9ww-hj94 | 16 | Guava changed its upper endpoint from 33.7.2 to 33.7.2-android. Seven selected versions remain listed. Retain all High blocks and require a desktop-compatible upstream update. |
| GHSA-hgj6-7826-r7m5 | 3 | Jackson removed two other package ranges. The com.fasterxml 2.13.4.2 range is unchanged. Keep investigation open for a coordinated core and databind update. |

The following 45 High occurrences previously had only register references.
The table records the version boundaries from the original reports, without
asserting runtime applicability or a drop-in fix. Each remains blocking.

| Advisory | Package | Count | Listed upstream fix versions | Action |
| --- | --- | ---: | --- | --- |
| GHSA-4g8c-wm8x-jfhw | netty-handler | 5 | 4.1.118.Final | Review the complete 4.1 networking set. |
| GHSA-4jrv-ppp4-jm57 | gson | 4 | 2.8.9 | Follow the client-managed library. |
| GHSA-57rv-r2g8-2cj3 | netty-codec-http | 3 | 4.1.133.Final, 4.2.13.Final | Match the installed Netty line. |
| GHSA-6jqx-86gh-f27w | netty-codec-http | 4 | 4.1.136.Final, 4.2.16.Final | Check codec and handler alignment. |
| GHSA-78wr-2p64-hpwj | commons-io | 7 | 2.14.0 | Update through the launcher distribution. |
| GHSA-f6hv-jmp6-3vwv | netty-codec-http | 3 | 4.1.133.Final, 4.2.13.Final | Verify the client networking modules together. |
| GHSA-jppx-w49h-x2qq | netty-codec-http | 4 | 4.1.136.Final, 4.2.16.Final | Retain each original game scope. |
| GHSA-mvh2-crg5-v77c | netty-codec-http | 4 | 4.1.136.Final, 4.2.16.Final | Check codec and transport together. |
| GHSA-p6xc-xr62-6r2g | log4j-core | 3 | 2.12.3, 2.17.0, 2.3.1 | Check core and launcher logging configuration. |
| GHSA-p979-4mfw-53vg | netty-all | 3 | 4.1.42.Final | Recheck the complete aggregate JAR. |
| GHSA-pq2g-wx69-c263 | json-smart | 3 | 2.5.2 | Recheck accessors and the consuming library. |
| GHSA-rwm7-x88c-3g2p | netty-transport-classes-epoll | 2 | 4.2.13.Final | Match the Linux classes and native transport. |

## Scoped upstream warnings

The first 43 Moderate cases below have no direct mod dependency and have a specific
fixed version of the same Maven package in a verified launcher distribution.
For Netty the comparison remains on the same minor line. Each ledger entry
binds its own source and full inventory, the other game, its launcher SHA-1
and the vendor library SHA-1. No finding is marked fixed or inapplicable.

| Package | Advisory IDs | Count | Example launcher adoption |
| --- | --- | ---: | --- |
| commons-compress | GHSA-4g9r-vxhx-9pgx, GHSA-4265-ccf5-phj5 | 11 | 1.20.5 supplies 1.26.0 |
| httpclient | GHSA-7r82-7xv7-xcpj | 3 | 1.18 supplies 4.5.13 |
| netty-common | GHSA-389x-839f-4rhx, GHSA-xq3w-v528-46rv | 15 | 1.21.5 supplies 4.1.118.Final and 1.21.4 supplies 4.1.115.Final |
| netty-codec-http | GHSA-4mp9-239f-g9hg, GHSA-6cqp-g7gg-8hr5, GHSA-gcjf-9mgh-3p7g, GHSA-q4f6-jm68-57ww, GHSA-hvcg-qmg6-jm4c | 14 | 26.3 supplies 4.2.16.Final and 26.2 supplies 4.2.15.Final |

## Later vendor versions

A separate 102 matches have an update in another official distribution
past the endpoint for the original package and affected range. The
comparison uses only ordinary numeric versions or Netty Final releases
on the same major line and, for Netty, the same minor line. Each example
has a different archive SHA-256, the same Maven package and a later game.
The example package is in that game's inventory. The same advisory was
absent for that version in the retained scan. No other claim about the
newer package or game follows. The original game is still affected.

| Library | Occurrences | Vendor example | Distribution to follow |
| --- | ---: | --- | --- |
| msal4j | 1 | 1.21.4 uses 1.17.2 | Keep the authentication library with the client distribution. |
| commons-io | 3 | 1.18 uses 2.11.0 | Follow the client filesystem libraries. |
| netty-codec-http | 10 | 26.2 uses 4.2.15.Final | Keep 4.2 modules together. This does not address 4.1. |
| netty-handler | 3 | 1.20.2 uses 4.1.97.Final | Use the 4.1 networking set selected by the game. |
| commons-compress | 4 | 1.20.5 uses 1.26.0 | Follow the launcher archive stack and companion libraries. |
| commons-lang3 | 12 | 1.21.11 uses 3.19.0 | Retain the same package and major line. |
| httpclient | 6 | 1.18 uses 4.5.13 | Check the matching client HTTP components. |
| log4j-core | 63 | 26.2 uses 2.26.0 | Keep the logging API, core and launcher configuration together. |

Every warning references the original product and inventory, the precise
affected section, the endpoint, the later game's manifest and the two
archive hashes. These examples identify the distribution owner. They
cannot be transplanted to another group, used as a client override or
substituted for runtime evidence. A package under another coordinate, an
Android-only boundary or an update on another Netty line is insufficient.

## Remaining decisions

Offline comparison leaves 345 blocking matches in 13 groups. These include
all 22 Critical and 177 High, plus 131 Moderate and 15 Low. The 145 visible
warnings consist of 143 Moderate and two Low. Changing the source or full
inventory restores failure in all 145 cases. The original 490 matches,
including the 19 changes and the 45 newly documented High cases, remain
traceable. No original job is reclassified. Keep all ten transition
monitors active during overlap. A fresh authoritative result is required
before each handoff. Independent runtime observation and the owner
release decision remain separate.
