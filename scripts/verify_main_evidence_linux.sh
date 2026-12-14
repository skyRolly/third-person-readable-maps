#!/usr/bin/env bash
set -euo pipefail

candidate=6e2e8d73818bdf67f8984c94884037723e3a8dba
tree=8e9d2f461f956b96eef14ea731c2468339f62a83
parent='5c89d28bda873b440315155def18290b9aefd218'
bundle_sha=1758a4dcbccfd6f2f8a753f2a051ddedefc4112390b1fcc452b22aeddcb736c8
branch=verification/pr91-reconciled-proof-20261214
repository=skyRolly/third-person-readable-maps
evidence="$RUNNER_TEMP/pr91-reconciled-linux-proof"
source="$RUNNER_TEMP/pr91-reconciled-linux-source"
temporary="$RUNNER_TEMP/pr91-reconciled-linux-temp"
bundle="$GITHUB_WORKSPACE/verification/main-historical-ci-evidence.bundle"
mkdir -p "$evidence" "$temporary"
locked=0
status=failed
cleanup() {
  rc=$?
  if [[ "$locked" == 1 ]]; then
    if ! sudo -n chown -R "$(id -u):$(id -g)" "$source"; then rc=1; fi
  fi
  printf 'status=%s\nexit=%s\n' "$status" "$rc" > "$evidence/outcome.txt"
  exit "$rc"
}
trap cleanup EXIT
[[ "$RUNNER_OS" == Linux && "$RUNNER_ARCH" == X64 ]]
[[ "$GITHUB_REPOSITORY" == "$repository" && "$GITHUB_REF" == "refs/heads/$branch" && "$GITHUB_EVENT_NAME" == push ]]
[[ "$(wc -c < "$bundle")" == 1383 && "$(sha256sum "$bundle" | cut -d ' ' -f 1)" == "$bundle_sha" ]]
python_path="$(realpath "$PROOF_PYTHON")"
[[ "$($python_path -I -S -B -c 'import platform; print(platform.python_version())')" == 3.15.2 ]]
git_path="$(command -v git)"
safe_path="$(dirname "$git_path"):$(dirname "$python_path"):/usr/bin:/bin"
repo_git() {
  env -i HOME="$temporary" PATH="$safe_path" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
    GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0 "$git_path" -C "$source" -c "safe.directory=$source" "$@"
}
env -i HOME="$temporary" PATH="$safe_path" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
  GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0 "$git_path" -c credential.helper= -c http.extraheader= \
  clone --quiet --no-checkout --single-branch --branch main "https://github.com/$repository.git" "$source"
repo_git -c credential.helper= -c http.extraheader= fetch --quiet --no-tags origin \
  refs/heads/fix/coordinator-windows-evidence-staging-20261214:refs/proof/staging
repo_git bundle verify "$bundle" > "$evidence/bundle-verification.log" 2>&1
repo_git fetch --quiet --no-tags --no-write-fetch-head "$bundle" \
  refs/heads/review-local/pr91-main-reconciled-20261214:refs/proof/pr91-reconciled
repo_git config core.autocrlf false
printf '* -text\n' > "$source/.git/info/attributes"
repo_git -c core.hooksPath=/dev/null checkout --quiet --detach "$candidate"
identity="$(repo_git show -s --format='%H %T %P' HEAD)"
[[ "$identity" == "$candidate $tree $parent" ]]
[[ -z "$(repo_git status --porcelain=v1 -uall --ignored=matching)" ]]
printf '%s\n' "$identity" > "$evidence/source-identity.txt"

# The source is not writable by the test account. The isolated children get
# a clean environment and their own network namespace, with no host network.
chmod -R a+rX "$source"
sudo -n chown -R root:root "$source"
locked=1
sudo -n chmod -R a-w "$source"
[[ ! -w "$source/scripts/validate_critical_reachability_evidence.py" ]]
parent_net="$(readlink /proc/self/ns/net)"
isolated_python() {
  sudo -n unshare --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" --init-groups -- \
    env -i HOME="$temporary" TMPDIR="$temporary" PATH="$safe_path" PYTHONDONTWRITEBYTECODE=1 \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0 \
    "$python_path" -I -S -B "$@"
}
cd "$source"
child_net="$(isolated_python -c 'import os;print(os.readlink("/proc/self/ns/net"))')"
[[ "$parent_net" != "$child_net" ]]
printf 'parent=%s\nchild=%s\n' "$parent_net" "$child_net" > "$evidence/network-namespace.txt"
isolated_python scripts/validate_critical_reachability_evidence.py > "$evidence/validator.log" 2>&1
grep -Fx 'Validated 490 source-bound finding records; 93 focused critical/high occurrences remain blocking.' "$evidence/validator.log" >/dev/null
isolated_python -m unittest discover -s tests -p test_issue45_review_validation.py -v > "$evidence/issue45-review-validation.log" 2>&1
grep -E '^Ran 18 tests in [0-9.]+s$' "$evidence/issue45-review-validation.log" >/dev/null
grep -Fx OK "$evidence/issue45-review-validation.log" >/dev/null
isolated_python -m unittest discover -s tests -p test_evidence_lifecycle.py -v > "$evidence/evidence-lifecycle.log" 2>&1
grep -E '^Ran 16 tests in [0-9.]+s$' "$evidence/evidence-lifecycle.log" >/dev/null
grep -Fx OK "$evidence/evidence-lifecycle.log" >/dev/null
isolated_python -c 'import sys; sys.path.insert(0, "tests"); import unittest; unittest.main(module="test_legacy_verifier_contract", argv=["unittest", "LegacyVerifierContractTests.test_historical_revisions_and_expanded_current_paths_remain_distinct"])' > "$evidence/contract-revision.log" 2>&1
grep -E '^Ran 1 test in [0-9.]+s$' "$evidence/contract-revision.log" >/dev/null
grep -Fx OK "$evidence/contract-revision.log" >/dev/null
for control in test_review_followup_round8.py:12 test_review_followup_round8_lifecycle.py:6 test_review_followup_round9.py:14 test_review_followup_round9_lifecycle.py:4; do
  pattern="${control%:*}"
  count="${control##*:}"
  log="$evidence/${pattern%.py}.log"
  isolated_python -m unittest discover -s tests -p "$pattern" -v > "$log" 2>&1
  grep -E "^Ran $count tests? in [0-9.]+s$" "$log" >/dev/null
  grep -Fx OK "$log" >/dev/null
done
[[ -z "$(repo_git status --porcelain=v1 -uall --ignored=matching)" ]]
sha256sum "$evidence/validator.log" "$evidence/issue45-review-validation.log" "$evidence/evidence-lifecycle.log" "$evidence/contract-revision.log" "$evidence"/test_review_followup_*.log > "$evidence/log-sha256.txt"
printf 'controller=%s\nsource=%s\ntree=%s\nparent=%s\nbundle_sha256=%s\nsource_unchanged=true\nnetwork_isolated=true\n' \
  "$GITHUB_SHA" "$candidate" "$tree" "$parent" "$bundle_sha" > "$evidence/verified.txt"
status=passed
