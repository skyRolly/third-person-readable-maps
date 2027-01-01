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
