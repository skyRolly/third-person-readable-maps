# Gradle upstream advisory refresh — 2026-12-04 UTC

The source-bound Gradle tool audit stopped as **incomplete** because upstream
changed the update times of the seven monitored advisories. This record reviews
the differences before refreshing those observations. It does not dispose of
any dependency finding, accept risk, or establish release readiness.

The retained [November 21 feed](../dependency-evidence/gradle-upstream-feed-2026-11-21.json)
has SHA-256 `2861b10b7bdf221e2ac438963bc5ec417d843535937a9f28a87af0412dca605c`.
The [December 4 feed](../dependency-evidence/gradle-upstream-feed-2026-12-04.json)
has SHA-256 `d79bdf8653f92cf033f25e4d895cf608c014838c94bc3a9d913bc12b04497a2b`.
The latter was fetched from the paginated public GitHub API for
`gradle/gradle/security-advisories` on December 4 UTC. Each feed has one page
and 28 advisory IDs; no ID was added or removed between these snapshots.
This comparison is bounded to those retained responses and is not evidence
about a future feed.

| Monitored advisory | Previous `updated_at` | Current `updated_at` |
|---|---|---|
| GHSA-3cfg-jpcr-gfp3 | 2026-11-10T17:47:43Z | 2026-12-01T16:47:44Z |
| GHSA-gqrr-4j89-5267 | 2026-11-10T17:47:29Z | 2026-12-02T10:38:25Z |
| GHSA-pcp8-98xm-c6pr | 2026-11-10T17:47:12Z | 2026-12-02T10:42:00Z |
| GHSA-99wf-vhq9-wm2x | 2026-11-19T21:03:10Z | 2026-12-01T16:48:10Z |
| GHSA-7f7r-77ff-fr6f | 2026-11-19T21:03:02Z | 2026-12-01T16:48:38Z |
| GHSA-4mf6-7pm2-6wm8 | 2026-11-19T21:02:56Z | 2026-12-01T16:49:02Z |
| GHSA-35pj-rg5r-8rpv | 2026-11-19T21:02:49Z | 2026-12-02T10:37:06Z |

For each of these seven records, the state, withdrawal status, severity, affected
ranges, and patched-version data are unchanged. All seven summaries were
rewritten for clarity. The descriptions of GHSA-gqrr-4j89-5267,
GHSA-pcp8-98xm-c6pr, and GHSA-35pj-rg5r-8rpv also changed only the visible
labels of links to related advisories; the destinations and other description
content are unchanged. The complete before and after records are retained for
independent review.

Other records in the feed also changed: in particular, the current range for
GHSA-2h6c-rv6q-494v includes Gradle 7.6.1 where the earlier range excluded it.
That difference must not be reduced to a formatting change. The proposed sources
here use Gradle 9.9.2; the tool evaluates **every** current advisory, including
those not in the seven-record change watch. On the retained current feed it
finds the same seven monitored issues for Gradle 9.8.2, four for 9.9.1, and no
upstream Gradle-tool matches for 9.9.2. A 7.6.1 scan remains incomplete when
required upstream severity metadata is absent; no clearance is claimed for it.

The refresh updates only the seven observed timestamps in the existing
fail-closed check. It retains detection of a later change or withdrawal, requires
supported ranges and complete records, and does not exempt any affected version.
A source-bound live query must still run for each new source identity. The
separate OSV/Minecraft runtime findings and the security gate in issue #45
remain open; independent review of this refresh is requested.

The previous candidate rehearsal is bound to the prior audit-script bytes.
Its retained index, manifest, checksums, and other files are unchanged, but the
mutable selection marks the rehearsal pending until a new source-bound,
non-publishing rehearsal is completed. Strict evidence validation must continue
to report that missing current rehearsal rather than relabeling the old run.
