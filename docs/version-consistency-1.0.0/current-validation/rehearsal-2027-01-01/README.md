# Candidate assembly on January 1, 2027 UTC

The [record](record.json) identifies coordinator
`d3aa586f88ece50d3d2bd41f8178ea03f6cb7ffe` and the reviewed input
manifest. The [payload](payload.zip) is a non-publishing assembly. The
13 pairs of Linux and Windows uploads, their original hosted attempt
records and all 48 versions are unchanged from the
[December 31 assembly](../rehearsal-2026-12-31/record.json). No new product
build, installed client observation, risk acceptance or production
authorization is attributed to this assembly.

The [release requirements](../../../../release/minecraft-runtime-requirements.json)
now cite the launcher manifests used by the selected dependency reports.
Of 48 rows, 32 had older URLs and SHA-1 values. Those revisions changed
arguments in 32 games, the asset index in 26 and listed libraries in five.
Games 26.1 through 26.3 now cite the publisher FreeType variants. The
26.3 manifest also cites a publisher shaderc variant. The Java components,
major versions, client downloads and logging settings did not change.
The advisory ledger and all product inputs remain unchanged.

Only the December 19 migration uses the
[original requirements](../../replay-sources-2026-12-19/minecraft-runtime-requirements.json.txt)
by digest. The current rehearsal checks the live requirements and
validator against the Git objects in the new payload. To verify the
selection offline, run `python3 -B scripts/validate_current_evidence.py`
from the repository root. Its strict `--require-complete` mode still
refuses the unresolved dependency matches in all 13 groups.
