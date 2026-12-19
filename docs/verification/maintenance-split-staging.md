# Maintenance split staging

This source is a local preparation for the 1.21.11 and 26.1-26.2 maintenance
groups. The read-only generator and ordinary validation controller are shared;
workflow branch filters are the explicit group adapters. The existing full CI
workflow is unchanged.

Do not publish this preparation as an activated transition. The trusted
default-branch writer currently admits only the 26.3 branches and cannot
consume these artifacts. The existing automatic workflows and their authority
boundaries also require a separately reviewed safe cutover that preserves
verification coverage. Group-specific security findings and owner integration
decisions remain open; the 26.3 maintenance acceptance does not apply here.

No generated snapshot, local context test, or staged workflow is evidence of
GitHub dependency indexing, alert delivery, actual game execution, or release
approval.
