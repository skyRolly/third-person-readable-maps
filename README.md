# Third Person Readable Maps

[![CI — coordination](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml?query=branch%3Amain)

A client-side Fabric mod that renders filled map contents on maps held in third-person view. Maps follow the holding arm, with layouts for the main hand, off hand, and occupied opposite hand, including left-handed players.

## Minecraft compatibility

The [`1.0.0` plan](release/plan.json) selects one JAR per maintenance branch.
Its [compatibility matrix](release/compatibility.json) covers 48 Minecraft
versions in 13 groups. All groups still need security clearance before release.
There is no coordinated 1.0.0 GitHub Release.

| Minecraft | Source branch | Java to play | Minimum Fabric Loader | JAR namespace |
| --- | --- | --- | --- | --- |
| 1.14, 1.14.1, 1.14.2, 1.14.3, 1.14.4 | [`mc/1.14-1.14.4`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.14-1.14.4) | 8 | 0.20.1 | intermediary |
| 1.15, 1.15.1, 1.15.2, 1.16, 1.16.1, 1.16.2, 1.16.3, 1.16.4, 1.16.5 | [`mc/1.15-1.16.5`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.15-1.16.5) | 8 | 0.20.1 | intermediary |
| 1.17, 1.17.1, 1.18, 1.18.1, 1.18.2, 1.19, 1.19.1, 1.19.2 | [`mc/1.17-1.19.2`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.17-1.19.2) | 16, 17 | 0.20.1 | intermediary |
| 1.19.3 | [`mc/1.19.3`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.19.3) | 17 | 0.20.1 | intermediary |
| 1.19.4, 1.20, 1.20.1, 1.20.2, 1.20.3, 1.20.4 | [`mc/1.19.4-1.20.4`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.19.4-1.20.4) | 17 | 0.20.1 | intermediary |
| 1.20.5, 1.20.6 | [`mc/1.20.5-1.20.6`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.20.5-1.20.6) | 21 | 0.20.1 | intermediary |
| 1.21, 1.21.1 | [`mc/1.21-1.21.1`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.21-1.21.1) | 21 | 0.20.1 | intermediary |
| 1.21.2, 1.21.3 | [`mc/1.21.2-1.21.3`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.21.2-1.21.3) | 21 | 0.20.1 | intermediary |
| 1.21.4, 1.21.5, 1.21.6, 1.21.7, 1.21.8 | [`mc/1.21.4-1.21.8`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.21.4-1.21.8) | 21 | 0.20.1 | intermediary |
| 1.21.9, 1.21.10 | [`mc/1.21.9-1.21.10`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.21.9-1.21.10) | 21 | 0.20.1 | intermediary |
| 1.21.11 | [`mc/1.21.11`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.21.11) | 21 | 0.20.1 | intermediary |
| 26.1, 26.1.1, 26.1.2, 26.2 | [`mc/26.1-26.2`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/26.1-26.2) | 25 | 0.20.1 | official |
| 26.3 | [`mc/26.3`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/26.3) | 25 | 0.20.1 | official |

Minecraft 1.17 and 1.17.1 use Java 16. The remaining games in that row use
Java 17. See the [runtime requirements](release/minecraft-runtime-requirements.json)
for the Java version of each game.

The [compatibility record](docs/compatibility.md) describes the API boundaries,
static checks and earlier installed-client tests. Installed-client, hardware
GPU and multiplayer testing is optional. The selected builds have no such
observations. Install only the JAR matching your game version in the client
instance's `mods` directory; map contents require the client to have received
the map data. Fabric API is not required; the server does not need the mod.

The [maintenance registry](release/maintenance-targets.json) and
[selected evidence](docs/version-consistency-1.0.0/current-evidence.json)
link all 48 declared versions to build identities and outstanding checks.
The [distance correction](docs/version-consistency-1.0.0/current-validation/legacy-map-backing/README.md)
covers 47 versions. The 26.3 build retains its
[earlier verification](docs/version-consistency-1.0.0/current-validation/map-backing-2026-12-29/README.md).
Build and dependency records alone do not establish installed-client acceptance.

## Build or contribute

`main` is the coordination branch: it owns documentation, the compatibility
matrix, release plans, authorization, orchestration and validation. It is not
a Minecraft build. Submit game-specific changes to the appropriate `mc/*`
branch; submit shared coordination changes to `main`. Port applicable changes
to every affected maintenance branch in separate reviewed PRs and record any
adaptation or deferral in the release plan.

Follow the product branch README for JDK 25, Python and fixture prerequisites.
For example, to validate a 1.21.11 build from the checkout root on Linux:

```sh
git checkout mc/1.21.11
python3 scripts/local_build.py --validate
```

On Windows use `python scripts/local_build.py --validate`. Ordinary builds
use private workspaces. For a local handoff use the product branch's validated
bundle and receipt. Raw `build/libs/` files carry no validation claim.
For hosted results verify the downloaded JAR digest against the exact job.
Maintenance pushes run both Linux and Windows builds and a separate dependency
graph job. PRs also check the merge tree. Use a successful whole push attempt
when selecting a pair of cross-platform build receipts.

## Coordinated releases and dependencies

One reviewed `X.X.X` mod version is shared across all branches. A reviewed
plan pins each source commit and JAR digest. One annotated tag without a
`v` prefix identifies the approved `main` coordination commit, and one GitHub
Release contains one JAR per admitted group, a provenance manifest and
checksums. A coordinated release requires all selected groups to be admitted
and verified against the exact final JARs. The [owner integration policy](docs/owner-only-integration-policy.md)
distinguishes manual source integration from release authorization. Exact-source
CI, security review and a non-publishing rehearsal remain required. Only the
owner can request draft preparation and publication in two separate dispatches.
Any configured environment protections still apply.

Dependabot targets Gradle and Actions on all 13 maintenance branches and
Actions on `main`. The [weekly audit](.github/workflows/dependency-audit.yml)
checks all 13 maintenance branches. The legacy selector has no active groups.
The [monitoring record](docs/dependency-monitoring.md) explains the handoff.
The [advisory ledger](docs/security-advisories.md) records unresolved findings.
The [release-readiness record](docs/release-readiness-1.0.0.md) distinguishes
the current evidence from historical plans.

Report bugs with the Minecraft, Fabric Loader, Java and mod versions, steps to
reproduce and the relevant client log. Licensed under [MIT](LICENSE).
