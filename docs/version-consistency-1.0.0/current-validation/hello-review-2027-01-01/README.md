# Scope of the legacy SNI buffer review

This review covers only the embedded netty-handler 4.1.25.Final in the
selected netty-all 4.1.25.Final. Keep the published affected version ranges
and every scanner match. The unit of review is the advisory, component,
inventory, source and group together. Three decisions apply separately in
each of 1.14-1.14.4, 1.15-1.16.5 and 1.17-1.19.2.

| Published record | Required implementation |
| --- | --- |
| [GHSA-6mjq-h674-j845](https://github.com/netty/netty/security/advisories/GHSA-6mjq-h674-j845) | ClientHello buffer allocation in SslClientHelloHandler |
| [GHSA-x4gw-5cx5-pgmh](https://github.com/netty/netty/security/advisories/GHSA-x4gw-5cx5-pgmh) | Initial allocation of that buffer |
| [GHSA-fccg-mwvh-qqg4](https://github.com/netty/netty/security/advisories/GHSA-fccg-mwvh-qqg4) | Reassembly of fragmented messages into the dedicated buffer |

## How the earlier implementation differs

The 2018 tag predates both the addition of fragmented handshake support in
[Netty #9806](https://github.com/netty/netty/pull/9806) and the subsequent
introduction of SslClientHelloHandler in
[Netty #9827](https://github.com/netty/netty/pull/9827). The first change
matters because a class rename alone would provide insufficient evidence.
Both changes are ancestors of the later 4.1.68.Final tag.

In the earlier library SniHandler extends AbstractSniHandler, which extends
ByteToMessageDecoder directly. There is no SslClientHelloHandler or dedicated
handshake buffer. The buffer member references across the entire six-class
family cover access, index, string and diagnostic operations. They include
neither buffer creation through ByteBufAllocator nor copying via writeBytes.
The later seven-class family has the additional base class, the buffer field
and both operations. All three later embedded findings remain blocking.
The separate handler fallback advisory GHSA-c4c3-7fpv-j4q5 stays open
because fallback behavior can exist independently of buffer assembly.

## Source and limits

The release source members from Maven Central agree with the upstream tags.
The 237 earlier and 332 later handler class files agree byte for byte with
their respective aggregate entries. See classes.json for the tagged source
hashes, ancestry, class hashes, declarations and symbol lists. The two
unchanged origin reports from PR #291 are retained in origins.zip. Their
Linux and Windows archive inventories cover all 48 versions. Nineteen use
one of the two aggregates, including sixteen with the older component.
The separate static survey of 114 unique archives across those nineteen
selections found no other provider of the family. The temporary transport
comparison on PR #291 is outside the basis of this review.

A new source, distribution, provider, scope or changed advisory requires
reassessment. Preserve every other result. This review grants no exception
for other SNI behavior, alternative distributions, user-installed code or
other handler releases. It supplies no runtime observation, risk acceptance
or release authorization.

## Retained audit results

The [earlier main audit](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53196357291)
and [the first proposal attempt](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53212453886/attempts/1)
both failed. The earlier main commit supplies the comparison reports.
The two intervening diagnostic merges changed no scanner, ledger, product
or selection. The first proposal attempt supplied all three changed groups
together. The only changed fields within those reports are the disposition
and blocking flag on the nine reviewed matches. The three original graphs,
dependency reports and Gradle tool reports are retained in uploads.zip.

The other ten groups keep their original selected reports. Nine were
byte-identical in the first attempt. For 1.20.5-1.20.6, the first job could
not resolve kotlin-metadata-jvm 2.4.10. Its tool check passed, but it had
no graph. A [single-job retry](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53212453886/attempts/2)
produced a byte-identical dependency report and the original clean tool
result. It still failed the advisory check. No retry artifact supplies a
changed decision. Read [index.json](index.json) for the exact run, source
and attempt attribution.

The verifier checks both retained platform inventories and the original
ledger, [previous selection](previous-selection.json), [inputs](inputs.zip)
and [reports from the same attempt](uploads.zip) against their digests.
All 786 occurrences remain visible. There are 29 Critical, 302 High,
242 Moderate and 20 Low blocking occurrences. The 193 others comprise
172 upstream warnings and 21 source-specific inapplicability decisions.

~~~sh
python3 -B -m unittest discover -s tests -p test_http_format_review.py
python3 -B scripts/validate_current_evidence.py
~~~
