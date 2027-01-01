# Legacy Netty module coverage

The [January 1 baseline](https://github.com/skyRolly/third-person-readable-maps/actions/runs/53158526411)
queried the aggregate coordinates. Its original reports and Gradle and
launcher inventories remain unchanged. The three affected groups use
the following io.netty:netty-all artifacts. The other 29 games do not
use either aggregate.

| Version | Game versions | Bytes | SHA-256 | Matched classes | Native resources |
| --- | --- | ---: | --- | ---: | ---: |
| 4.1.25.Final | 1.14 through 1.17.1 | 3823147 | 972642d0037706485747d34ce50fd67a15f0ed3d8a781882d683824c9977bc86 | 2528 | 2 |
| 4.1.68.Final | 1.18 through 1.18.2 | 4515045 | 21e9d45194ee99b1415cc85463555417e494baf87c5d285877a7584328122f02 | 2889 | 6 |

## Reproduce the static comparison

1. Read the runtime manifest references in the three selected audit
   reports. Check each publisher manifest by SHA-1. Compare its library
   path, URL, SHA-1 and size with the corresponding aggregate. The two
   publisher archives were also identical to the Maven Central copies.
2. Use the names in the aggregate's
   `META-INF/io.netty.versions.properties` as candidates. Fetch the
   [component JARs](components.csv) from Maven Central under
   `io/netty/<module>/<version>/<module>-<version>.jar`. Check their
   SHA-256 values. Compare ZIP members without executing or extracting
   library code. Exclude directory entries and the root module descriptor.
3. For each component, collect entries ending in .class with the same
   path and bytes in the aggregate. Hash the JSON object mapping those
   paths to lowercase SHA-256 hex digests with sorted keys, ASCII
   encoding, no whitespace and no trailing newline. The table records
   the component class count, match count and this set digest.
   Each included component matches in full. Their union covers all
   5,417 classes. The 2.0.8.Final tcnative metadata entry had no class
   match and does not supply a package identity.
4. Compare [native resources](native.csv) with each matching
   `<module>-<version>-<classifier>.jar`. These eight byte matches
   use the same module coordinates as their Java classes. They do not
   imply that a native library loaded on a particular platform.

An independent public OSV query on 2027-01-01 UTC returned 76 and 68
package/advisory pairs for the two component lists. They span 74
distinct advisory IDs and 296 group/package/advisory identities. The
counts describe that query only. A library match does not establish
exposure, remediation, or approval to release.
