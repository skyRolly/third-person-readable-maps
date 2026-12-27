# Third Person Readable Maps

[![CI — coordination](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/skyRolly/third-person-readable-maps/actions/workflows/ci.yml?query=branch%3Amain)

A client-side Fabric mod that renders filled map contents on maps held in third-person view. Maps follow the holding arm, with layouts for the main hand, off hand, and occupied opposite hand, including left-handed players.

## Minecraft compatibility

Each row has its own maintained source branch and distributable JAR. The listed
Minecraft versions are explicit support targets. The table follows the three
groups in [release compatibility](release/compatibility.json). The proposed
coordinated mod version `1.0.0` has no coordinated GitHub Release.

| Minecraft | Source branch | Java to play | Fabric Loader | Artifact |
| --- | --- | --- | --- | --- |
| 1.21.11 | [`mc/1.21.11`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/1.21.11) | 21+ | 0.20.1+ | One intermediary/remapped JAR |
| 26.1, 26.1.1, 26.1.2, 26.2 | [`mc/26.1-26.2`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/26.1-26.2) | 25+ | 0.20.1+ | One shared official-name JAR |
| 26.3 | [`mc/26.3`](https://github.com/skyRolly/third-person-readable-maps/tree/mc/26.3) | 25+ | 0.20.1+ | A separate official-name JAR |

The [compatibility record](docs/compatibility.md) describes the API boundaries,
static checks and installed-client tests. Further graphical testing remains a
release gate. Install only the JAR matching your game version in the client
instance's `mods` directory; map contents require the client to have received
the map data. Fabric API is not required; the server does not need the mod.

The [maintenance registry](release/maintenance-targets.json) also includes
ten integrated groups covering 1.14 through 1.21.10. Their release admission
remains pending. The [integrated checkpoint](docs/version-consistency-1.0.0/current-validation/owner-integrated-2026-12-27/README.md)
links all 48 declared versions to build identities and outstanding checks.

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
The 26.3 maintenance push provides bounded ordinary validation.

## Coordinated releases and dependencies

One reviewed `X.X.X` mod version is shared across all branches. A reviewed
plan pins each source commit and runtime evidence. One annotated tag without a
`v` prefix identifies the approved `main` coordination commit, and one GitHub
Release contains one JAR per admitted group, a provenance manifest and
checksums. The [owner integration policy](docs/owner-only-integration-policy.md)
distinguishes manual source integration from release authorization. Exact-source
CI, security review, runtime acceptance and independent deployment approval
remain separate release requirements.

Dependabot targets Gradle and Actions on all 13 maintenance branches and
Actions on `main`. Ten groups use exact-source transition monitoring and
three use authoritative branch audits. The [monitoring record](docs/dependency-monitoring.md)
explains actual coverage and the [advisory ledger](docs/security-advisories.md)
records unresolved findings.
The [release-readiness record](docs/release-readiness-1.0.0.md) distinguishes
the current evidence from historical plans.

Report bugs with the Minecraft, Fabric Loader, Java and mod versions, steps to
reproduce and the relevant client log. Licensed under [MIT](LICENSE).
