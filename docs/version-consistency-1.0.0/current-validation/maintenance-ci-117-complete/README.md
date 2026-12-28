# Maintenance CI and monitoring after PR 227

PR 227 was integrated by the owner as
01bc62d2669948216a679e0045485de56f94d312. Its exact reviewed tree is
39bd646970ef5c9cb0cb1cb2fdfe31a62bc4d142. The CI-only update gives the native
Windows build up to 90 minutes. The preceding cancelled push and partial
Linux result remain in the [previous archive](../maintenance-ci-2026-12-28/).

The [transition](transition.json) binds the owner merge and reviewed Git
objects, their predecessor inputs and both actual build receipts. The
[hosted records](hosted.json) cover successful whole owner pushes for all
13 groups and 48 declared versions. The 12 unchanged groups retain their
original observations. The new 1.17-1.19.2 run completed Linux and native
Windows builds and read-only dependency generation in one actual push
attempt. Both verified JARs match the earlier reviewed artifact. The
product flow exercised pinned Java 16, 17 and 25 fixtures on both hosts.

The [adjacent-version controls](negative.json) cover all nine established
unsupported combinations on the selected sources. The 1.19.3 artifact was
rejected on 1.19.2 because that launcher inventory lacks the JOML coordinate
required by its verifier. The assessment cites both actual runtime
inventories and retains the original execution output.

The [audit records](audits.json) retain all 490 unresolved matches. The
new scoped read-only resolution reported 53 for 1.17-1.19.2, with identical
advisory and package pairs and observation fingerprints compared with the
preceding source. The other 12 reports retain their original execution and
digests. Gradle tool review remains incomplete on all 13 sources.

Scheduled audits and manual audits with an empty group input select the full
legacy matrix. A manual audit can select one active group after that
source changes. The selector validates the full matrix first and applies the
same source verification, snapshot and advisory checks to the selected group.
Its new artifacts cover only that group. Source pins remain exact.

Independent security checks, advisory dispositions, build-credential review,
installed client acceptance, and release approval remain pending. The
current push artifacts can serve as private test inputs after receipt and
archive verification.
