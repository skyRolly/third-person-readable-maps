# Optional providers in three launch configurations

This review covers the stock 1.18, 1.18.1 and 1.18.2 runtime scopes in
1.17-1.19.2. The inventory and selected product are unchanged. None of the
three records has a Gradle scope. All three version matches remain in the
audit. The dispositions concern a required implementation missing from
these particular class paths.

* [GHSA-4qhr-g3c6-fcfx](https://github.com/advisories/GHSA-4qhr-g3c6-fcfx)
  concerns the XML decoder. The embedded 4.1.68.Final class constructs
  Aalto InputFactoryImpl during initialization. No reviewed input supplies
  that class. The separate XML frame decoder is outside this decision.
* [GHSA-f6hv-jmp6-3vwv](https://github.com/advisories/GHSA-f6hv-jmp6-3vwv)
  covers the HTTP and HTTP/2 selectors. Both embedded implementations
  support gzip and deflate. Their only additional route is conditional
  on Brotli availability, which requires Brotli4jLoader. That provider
  is absent. Neither implementation selects Snappy or Zstandard. The
  presence of a standalone Snappy decoder is recorded and its own
  advisories are unaffected.

[classes.json](classes.json) binds the component and aggregate class
digests, required references, positive provider examples and prior HTTP
selector analysis. The two provider examples are separate static controls.
They were never added to the selected inputs. See the Linux and Windows
[original reports](origins.zip) for the archive and Java 17 system resource
checks on [PR 294](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53218021017).
The reports include the launcher selection for all 48 games. The additional
static inventory covers 64 distinct archives across the three configurations,
including original and remapped clients, the mod and loader components.
The full launcher manifest comparison also checks all 83 distinct library
archives, including classifiers outside the two platform selections.

Reopen for changes to the advisory, version, selected product, inventory,
runtime, loader, class path or transformations. Additional mods and modified
installations require separate assessment. The older aggregate, build
scope and all other codecs remain outside these decisions. No decoder or
native provider was exercised. This is neither a game test nor a security
observation or authorization to release.

## Collection across midnight UTC

The [earlier main audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53214328022)
and [proposal audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53219483334/attempts/1)
both failed. All thirteen Gradle 9.9.4 tool reports remain clean. The
two intervening diagnostics changes affected no product, scanner, ledger
or selection. The new scan of 1.17-1.19.2 ran on January 2, 2027 UTC. Its
retained [uploads](uploads.zip) contain the original dependency graph,
Gradle report and dependency report. The only changes to that report are
the collection date and the disposition and blocking flag for the three
reviewed matches. The twelve other selections retain the original reports.
Their fresh scans agree with the earlier main audit in every field except
for the dates of jobs that ran after midnight. For 1.19.3, 1.21.11, 26.1-26.2
and 26.3, the older selected reports omit the empty additional_intermediary
object emitted by both scans. These four scopes have no supplemental
coordinates. The index records both preceding hashes for each of them.
In [index.json](index.json), collection_days records
the new scan dates by group and unchanged records the fresh report hashes
for groups with no change in findings. No old report has been overwritten.

The verifier pins the [previous selection](previous-selection.json),
[updated inputs](inputs.zip), both platform reports and the new upload
hashes. Of 786 visible matches, 29 Critical, 299 High, 242 Moderate and
20 Low still block. The others are 172 upstream warnings and 24 narrowly
scoped decisions. All thirteen groups still fail the release check.

~~~sh
python3 -B -m unittest discover -s tests -p test_codec_provider_review.py
python3 -B scripts/validate_current_evidence.py
~~~
