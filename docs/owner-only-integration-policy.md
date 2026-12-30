# Owner-only integration and release authorization

The repository owner selected owner-controlled PR integration and removed all
branch-protection policies and rulesets. The owner manually inspects and merges
PRs; GitHub self-approval is not used or required. Successful exact-head checks
are voluntary integration evidence, not enforced branch rules.

`scripts/authorize_release.py` applies this policy to release source heads. For
each coordinated branch it requires an unprotected exact head, no effective
branch rules or repository rulesets, one unambiguous PR merge into that branch,
and the repository owner as the recorded merger. It then requires the current
push CI run and the branch-role checks on that exact commit. It does not require
an independent PR approval or claim that `mergeable` establishes safety.

Release authorization checks the current candidate evidence in strict mode
before building and before each release write. The plan and configuration must
cover every selected group, with matching commits, versions and JAR digests.
As of 2026-12-30 UTC, installed-client, graphical, hardware GPU and multiplayer
observations are optional. A group with no current observations records
`not-observed` and pins the exact integrated build digest in the reviewed
plan. Each version still needs static API verification. The manifest and
download notes disclose the absence of testing. Any submitted runtime reports
must cover the group and match the current source and JAR. Historical reports
keep their original identities, even for identical JARs. The on-device
checklist in [Issue #46](https://github.com/skyRolly/third-person-readable-maps/issues/46)
remains useful for testing. This change does not resolve a known defect
or alter the independent security requirements in
[Issue #45](https://github.com/skyRolly/third-person-readable-maps/issues/45).

The authorizer also requires the configured release environment and an actual
independent deployment approval for the relevant first-attempt dispatch. Source-bound
artifact verification, dependency security including runtime dependencies,
the separate security observations and publication safeguards remain required.
Candidate rehearsal is non-publishing and cannot authorize a tag, draft,
or public release.

The current integration execution and any unsatisfied gates are tracked in
[Issue #44](https://github.com/skyRolly/third-person-readable-maps/issues/44).
