# Retained round-seven observations

The [archive](round7-retained-observations.zip) and
[manifest](round7-retained-observations.json) make all thirteen historical graph
observations retrievable from a fresh checkout. They contain the exact metadata
observation, dependency artifact ZIP, extracted snapshot and producer job log
identified by each entry in the
[original source inventory](review-followup-round7-source-and-inventory.json).
The original inventory and its capture-workspace paths remain unchanged.

The manifest maps each exact historical path to one archive member and records
its original SHA-256 and byte count. It also binds the archive and original
source inventory. All 52 members were recovered from the original delivery
whose SHA-256 is recorded in the manifest, then verified against the original
inventory's independently retained digests. No filename search, new API
observation or current branch head substitutes for an original observation.

Run this check from the repository root:

```sh
python -m unittest discover -s tests -p test_retained_review_observations.py -v
```

The check verifies the ZIP digest, exact member set, duplicate absence, CRCs,
byte counts and all original observation digests. ZIPs and JSON are data only;
the check does not execute their contents or contact GitHub. Reviewers can open
an individual member using its manifest name after this check passes. The
committed archive remains available independently of hosted artifact retention.

These are historical observations for the recorded round-seven source commits
and job attempts. Retaining them does not rerun CI, refresh advisory queries,
approve a current proposal, accept risk, authorize release or enable submission.
