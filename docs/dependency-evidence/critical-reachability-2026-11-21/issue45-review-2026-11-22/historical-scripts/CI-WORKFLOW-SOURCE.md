# Historical CI workflow source

The immutable Issue #45 supporting record identifies `.github/workflows/ci.yml`
by SHA-256 `43d94700ed4460dd7e9a534daccff3302fed5eb70e870166dbd96cc6fb6666b3`
and 3819 bytes. The adjacent `ci.yml` preserves those bytes from commit
`7d7c1de1061f0c9d0a63a4582d4a1aa1b7088112`; its Git blob is
`8f80f51099e41b4958d687d77aa969cf6e2b15bd`. Commit
`589f313fde7266a093acde39c63e3a3287237445` contains the same workflow blob.
The original evidence record and its source identities are unchanged.

The main workflow at `481e53b353a0df37d302631b70ae7483dd1a44d1` has
SHA-256 `4116e8d55349701df87740434b3a1b01a5f9bb6c70ef153d651c6ca5196d30b5`.
The coordinator integration adds the ordered monitoring ancestry gate; its
current workflow is independently pinned to SHA-256
`ea275a4221b30fcfdc78fe420d5cf6ff795f24a2dd9718585a16248b63d95cd3`.
Any later workflow change requires review of that current-source binding.
These checks neither authorize a release nor establish a new execution or
security disposition.
