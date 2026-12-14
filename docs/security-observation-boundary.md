# Security Observation Boundary

Routine coordination validation and security observations remain independent.
The existing security jobs retain their names, Linux and Windows matrix,
source-bound static validation, and release-blocking meaning.

For pull requests and pushes to main or coordination branches, the security
jobs inspect only an already completed, manually observed workflow run for the
exact source commit. They do not start the security experiments. Missing,
failed, incomplete, expired, mismatched, or unverified evidence fails the
original security job. A pull request merge checkout must have the same tree
as the observed candidate; an unrelated base change cannot borrow the result.
The original experiments remain available only through an explicit manual
workflow dispatch. No manual execution is implied or authorized by this file.

The first verifier queries public GitHub metadata without a repository token.
It checks the repository and workflow identities, exact source commit, event,
latest run, both platform jobs, required steps, and artifact metadata. Its
report remains pending until every bounded artifact ZIP has been streamed and
hashed against GitHub's recorded digest. A first attempt is required because the
artifact listing does not bind an artifact to a particular retry.

GitHub requires authentication to download artifact bytes, even for this
public repository. A pinned GitHub-owned action receives a job-scoped token with
only contents and Actions read permissions. Its reviewed inline code sends the
token only to the fixed GitHub API endpoint; the storage redirect is allowlisted
and receives no token. It does not call repository scripts or execute artifact
contents. It does not retain artifact bytes, print token or redirect values, or
provide the token to other steps. A missing API response, unavailable artifact,
digest mismatch, timeout, or invalid redirect fails the existing security job.
Synthetic offline controls exercise this transport without network or real
credentials. The observed report does not itself grant security acceptance,
merge authorization, or release authorization.

A main push with no earlier exact-source manual observation therefore fails
closed. Historical source-bound observations are not reclassified as current
evidence. Issues 45 and 46 and all release gates remain in effect regardless
of ordinary CI results. Owner-controlled review and any separately authorized
security observations remain necessary.
