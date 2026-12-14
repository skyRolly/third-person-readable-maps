#!/usr/bin/env bash
set -euo pipefail

candidate=c85fca6e715412fd9c242ae27748fbab7933dfbf
tree=dcec2aaf203ead935f60a75e407e8562fc29b051
parent='94c6f146e533cd10bd375aae5d6a34b5baa9d2a6'
bundle_sha=db98a2e1bbdda7eabc7f4d5f76e80c74656b74a6c570e088d8b830757b0f3bd7
branch=verification/pr91-security-boundary-proof-20261214
repository=skyRolly/third-person-readable-maps
evidence="$RUNNER_TEMP/pr91-security-boundary-linux-proof"
source="$RUNNER_TEMP/pr91-security-boundary-linux-source"
temporary="$RUNNER_TEMP/pr91-security-boundary-linux-temp"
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
[[ "$(wc -c < "$bundle")" == 1714 && "$(sha256sum "$bundle" | cut -d ' ' -f 1)" == "$bundle_sha" ]]
python_path="$(realpath "$PROOF_PYTHON")"
[[ "$($python_path -I -S -B -c 'import platform; print(platform.python_version())')" == 3.15.2 ]]
git_path="$(command -v git)"
node_path="$(command -v node)"
[[ "$("$node_path" --version)" == v24.12.0 ]]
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
repo_git -c credential.helper= -c http.extraheader= fetch --quiet --no-tags origin '+refs/heads/*:refs/remotes/origin/*'
for commit in 7a1b079e1db40bd687a28f95e7111b2e6bed44d6 5c1876285d2365d7d69f84e0630ee507377f9256; do
  repo_git cat-file -e "$commit^{commit}"
  repo_git show "$commit:.github/gradle/no-github-credentials.init.gradle" > /dev/null
done
repo_git bundle verify "$bundle" > "$evidence/bundle-verification.log" 2>&1
repo_git fetch --quiet --no-tags --no-write-fetch-head "$bundle" \
  refs/heads/review-local/pr91-ci-separated-20261214:refs/proof/pr91-security-boundary
repo_git config core.autocrlf false
printf '* -text\n' > "$source/.git/info/attributes"
repo_git -c core.hooksPath=/dev/null checkout --quiet --detach "$candidate"
identity="$(repo_git show -s --format='%H %T %P' HEAD)"
[[ "$identity" == "$candidate $tree $parent" ]]
[[ -z "$(repo_git status --porcelain=v1 -uall --ignored=matching)" ]]
printf '%s\n' "$identity" > "$evidence/source-identity.txt"

# The network observation uses only the reviewed source, a synthetic event,
# and no artifact download. Its child environment contains no token.
(cd "$source" && env -i HOME="$temporary" TMPDIR="$temporary" PATH="$safe_path" \
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
  GIT_OPTIONAL_LOCKS=0 PYTHONDONTWRITEBYTECODE=1 "$python_path" -I -S -B \
  "$GITHUB_WORKSPACE/scripts/observe_security_boundary.py" --source "$source" \
  --temporary "$temporary" --evidence "$evidence") > "$evidence/security-boundary-network.log" 2>&1
# The source is not writable by the test account. The isolated children get
# a clean environment and their own network namespace, with no host network.
git_config="$temporary/proof.gitconfig"
"$git_path" config --file "$git_config" --add safe.directory "$source"
[[ "$("$git_path" config --file "$git_config" --get-all safe.directory)" == "$source" ]]
chmod -R a+rX "$source"
sudo -n chown -R root:root "$source"
locked=1
sudo -n chmod -R a-w "$source"
[[ ! -w "$source/scripts/validate_critical_reachability_evidence.py" ]]
parent_net="$(readlink /proc/self/ns/net)"
isolated_python() {
  sudo -n unshare --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" --init-groups -- \
    env -i HOME="$temporary" TMPDIR="$temporary" PATH="$safe_path" PYTHONDONTWRITEBYTECODE=1 \
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$git_config" GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0 \
    "$python_path" -I -S -B "$@"
}
cd "$source"
child_net="$(isolated_python -c 'import os;print(os.readlink("/proc/self/ns/net"))')"
[[ "$parent_net" != "$child_net" ]]
printf 'parent=%s\nchild=%s\n' "$parent_net" "$child_net" > "$evidence/network-namespace.txt"
isolated_python scripts/validate_critical_reachability_evidence.py > "$evidence/validator.log" 2>&1
grep -Fx 'Validated 490 source-bound finding records; 93 focused critical/high occurrences remain blocking.' "$evidence/validator.log" >/dev/null
for control in test_observed_security_runs.py:15 test_critical_reachability_workflow.py:7 test_issue45_review_validation.py:18 test_dependency_split_workflow_contract.py:13 test_monitoring_publication_2026_12_14.py:2 test_monitoring_timeout_followup_2026_12_14.py:2; do
  pattern="${control%:*}"
  count="${control##*:}"
  log="$evidence/${pattern%.py}.log"
  isolated_python -m unittest discover -s tests -p "$pattern" -v > "$log" 2>&1
  grep -E "^Ran $count tests? in [0-9.]+s$" "$log" >/dev/null
  grep -Fx OK "$log" >/dev/null
done
sudo -n unshare --net -- setpriv --reuid "$(id -u)" --regid "$(id -g)" --init-groups -- \
  env -i HOME="$temporary" TMPDIR="$temporary" PATH="$safe_path" "$node_path" \
  tests/test_security_artifact_transport.js > "$evidence/test_security_artifact_transport.log" 2>&1
grep -Fx 'Nine synthetic artifact transport controls passed without network or real credentials.' "$evidence/test_security_artifact_transport.log" >/dev/null
[[ -z "$(repo_git status --porcelain=v1 -uall --ignored=matching)" ]]
sha256sum "$evidence/validator.log" "$evidence/security-boundary-network.log" "$evidence/security-boundary-network-proof.json" "$evidence"/test_*.log > "$evidence/log-sha256.txt"
printf 'controller=%s\nsource=%s\ntree=%s\nparent=%s\nbundle_sha256=%s\nsource_unchanged=true\nnetwork_isolated=true\n' \
  "$GITHUB_SHA" "$candidate" "$tree" "$parent" "$bundle_sha" > "$evidence/verified.txt"
status=passed
