# Gradle advisory content review - 2026-12-15 UTC

The earlier metadata review in
`docs/dependency-evidence/gradle-metadata-review-2026-12-15.json` remains
unchanged and records that three description changes were pending at that
time. A subsequent independent comparison is recorded in
`docs/dependency-evidence/gradle-content-review-2026-12-15.json`.

The comparison used the November 21 and December 4 feeds retained at the
exact source commit recorded in the new review. The December 4 records for
the three advisories match the current authoritative records field for field
as parsed JSON objects. In each description, normalizing only the display
labels of ordinary links to related Gradle advisory pages makes the old and
new descriptions identical; the link destinations and all remaining text
are unchanged. State, withdrawal status, severity and affected-version data
are unchanged. The earlier observations and their hashes are not replaced.

The current retained feed contains three additional advisory records. An
offline evaluation of that feed finds two Gradle 9.9.3 matches and no Gradle
9.9.4 matches. The two 9.9.3 matches correspond to the previously recorded
GRADLE-2026-0014 and GRADLE-2026-0015 aliases. This metadata observation is
not a fresh source-bound audit, an OSV scan, a disposition of Minecraft runtime
findings, risk acceptance, game validation or release authorization.

The audit also rejects missing or malformed withdrawal metadata before a
record can be treated as withdrawn. The timestamp change and withdrawal
controls remain fail closed. The security and release gates remain in force.
