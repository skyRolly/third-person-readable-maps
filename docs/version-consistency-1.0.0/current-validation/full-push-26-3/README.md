# Full product push for 26.3

The owner integrated producer policy PR 213 at
342399dbe3ce58918adba196368c9fd0ff9ec5f1
before integrating PR 211 at
b11d204e72a2710825005069fffd9eaac044b1e8.
The latter has the reviewed tree
801814e350dd02c1e0776d58448da2bab4d21c95.
The [commit record](merge.commit.json) is a JSON string. Decode the string
as ASCII to recover the exact Git object payload, including the significant
spaces in the signature. The validator checks its digest, Git ID, tree and
ordered parents. Neither a PR build nor an integration preview can stand in
for that push.

[CI attempt 1](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52086343438/attempts/1)
completed successfully, including the dependency graph job.
The PR-only merge integration job was skipped on this push.

| Platform | Build job | Original mod archive |
| --- | --- | --- |
| ubuntu-latest | [161054570289](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52086343438/job/161054570289) | 17968105780 |
| windows-latest | [161054570273](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52086343438/job/161054570273) | 17968569130 |

Both exports and the additional [bounded maintenance checks](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52086343450)
have JAR SHA-256
fc446e66f563f22c835d963b2473c787edcd4de914bd3e3133ed71d45ba77f18.
The two original CI archives, their distinct diagnostics, build receipts,
positive reports, checkout manifests and cleanup outcomes are identified
in [hosted.json](hosted.json). A retained staging name remains unconfirmed.
[Log excerpts](logs.json) preserve the checkout, wrapper, Gradle, test,
packaged API and upload outcomes. Static checks and Java fixtures do not
establish installed game or hardware acceptance.

The four previous selection files and their hashes remain unchanged.
The other twelve hosted entries are identical to the
[previous attempt readback](../push-attempts-2026-12-27/hosted.json).
Only the 26.3 build, static and entrypoint results have new attribution.
The ten transition monitors keep their original source pins.

[Read-only generation](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52086343431) and
[trusted submission](https://github.com/skyRolly/third-person-readable-maps/actions/runs/52086478775) succeeded.
GitHub accepted snapshot 140835147 for the non-default branch. The receipt
explicitly says it will not update repository dependency results.
The per-push graph does not count as a current security audit. The 11
previous 26.3 findings, within the 490 historical failures, stay bound to
c87a8fb11cbb065d16e203690735df6753fb3aaf.
Keep the source-specific security resolution pending. All thirteen runtime
groups and the non-publishing rehearsal are outstanding. No risk, deployment
or release is authorized.
