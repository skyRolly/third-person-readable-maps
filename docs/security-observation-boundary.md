# Security Observation Boundary

Routine coordination validation and security observations remain independent.
The existing security jobs retain their names, Linux and Windows matrix,
source-bound static validation, and release-blocking meaning.

For pull requests and coordination-branch pushes, the security jobs inspect
only an already completed, manually observed workflow run for the exact
candidate commit. They do not start the security experiments. Missing,
failed, incomplete, expired, mismatched, or unverified evidence fails the
original security job. A pull request merge checkout must have the same tree
as the observed candidate; an unrelated base change cannot borrow the result.

The verifier queries the public GitHub API without a repository token. It
checks the repository and workflow identities, exact source commit, event,
latest run, both platform jobs, required steps, and retained artifact metadata.
It downloads each bounded artifact only to hash its bytes against GitHub's
recorded digest; artifact contents are neither executed nor retained by this
check. A first attempt is required because the artifact listing does not bind
an artifact to a particular retry. An unavailable API or artifact fails closed.

The existing explicit workflow-dispatch and main-push behavior is retained.
Historical source-bound observations are not reclassified as current evidence.
The observation report never grants security acceptance, merge authorization,
or release authorization. Issues 45 and 46 and all release gates remain in
effect regardless of ordinary CI results.
