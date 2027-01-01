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
