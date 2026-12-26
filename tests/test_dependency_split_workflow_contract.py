"""Verify that pipeline-only migration changes retain explicit focused coverage.

This reads workflow text and repository files only. It does not run legacy
security exercises, product builds, network probes, or a snapshot submission.
"""
import ast
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
EXPECTED_PATHS = [
    ".github/workflows/ci.yml",
    ".github/workflows/credential-guard-tests.yml",
    ".github/workflows/dependency-split-checks.yml",
    ".github/workflows/dependency-split-submit.yml",
    ".github/workflows/round29-dependency-split.yml",
    ".github/dependency-submission/pr94-producer-policy.json",
    "scripts/generate_dependency_snapshot.py",
    "scripts/submit_validated_dependency_snapshot.py",
    "tests/test_generate_dependency_snapshot.py",
    "tests/test_submit_validated_dependency_snapshot.py",
    "tests/test_dependency_split_workflow_contract.py",
    "docs/dependency-submission-split.md",
    "verification/round29-sources/pr94-candidate.bundle"
]
LEGACY_JOBS = {
    "ci.yml": {
        "coordination": "Validate coordination",
        "live-release-prerequisites": "Validate live release prerequisites",
        "reachability-experiments": "Verify reachability experiments (${{ matrix.os }})",
    },
    "credential-guard-tests.yml": {
        "guard": "Verify Gradle credential guard (${{ matrix.os }})",
        "compare-builds": "Compare compiled diagnostic identities",
    },
}
CI_REQUIRED_COMMANDS = {
    "coordination": (
        r"(?m)^        run:[ \t]+python3?[ \t]+-m[ \t]+unittest"
        r"[ \t]+discover[ \t]+-s[ \t]+tests"
        r"(?:[ \t]+(?:-v|--verbose|-q|--quiet))?[ \t]*$"),
    "live-release-prerequisites": (
        r"(?m)^        run: .*scripts/validate_maintenance_targets\.py "
        r"--verify-remote --require-release-verifiers(?:\s|$)"),
}


def event_block(text, event):
    lines = text.splitlines()
    start = lines.index("  " + event + ":") + 1
    end = start
    while end < len(lines):
        line = lines[end]
        if line and not line.startswith(" "):
            break
        if re.match(r"  [A-Za-z_][A-Za-z0-9_-]*:", line):
            break
        end += 1
    return lines[start:end]


def exact_paths(text, event, field):
    lines = event_block(text, event)
    start = lines.index("    " + field + ":") + 1
    selected = []
    for line in lines[start:]:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith("      "):
            break
        if not line.startswith("      - "):
            raise ValueError("migration path must be an explicit list item")
        value = ast.literal_eval(line[len("      - "):])
        if (not isinstance(value, str) or not value or
                PurePosixPath(value).is_absolute() or
                any(part in ("", ".", "..") for part in value.split("/")) or
                any(char in value for char in "*?[]!\\\r\n")):
            raise ValueError("migration coverage requires an exact relative path")
        selected.append(value)
    if not selected or len(selected) != len(set(selected)):
        raise ValueError("migration coverage must be nonempty and unique")
    return selected


def event_matches(text, event, branch, changed_paths):
    """Evaluate the exact paths and literal/trailing-/** branches used here."""
    lines = event_block(text, event)
    branch_lines = [line for line in lines if line.startswith("    branches:")]
    if len(branch_lines) != 1:
        raise ValueError("coverage requires one explicit branch list")
    match = re.fullmatch(r"    branches: \[(.+)\]", branch_lines[0])
    if not match:
        raise ValueError("coverage requires an inline branch list")
    branches = []
    for item in match[1].split(","):
        item = item.strip()
        value = ast.literal_eval(item) if item.startswith(("'", '"')) else item
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_./-]+(?:/\*\*)?", value):
            raise ValueError("unsupported branch pattern in coverage contract")
        branches.append(value)
    if not any(branch == pattern or
               (pattern.endswith("/**") and branch.startswith(pattern[:-2]))
               for pattern in branches):
        return False
    includes = "    paths:" in lines
    excludes = "    paths-ignore:" in lines
    if includes and excludes:
        raise ValueError("an event cannot combine paths and paths-ignore")
    if includes:
        return bool(set(changed_paths) & set(exact_paths(text, event, "paths")))
    if excludes:
        return bool(set(changed_paths) - set(exact_paths(text, event, "paths-ignore")))
    return True


class DependencySplitWorkflowContractTests(unittest.TestCase):
    def assert_legacy_contract(self, name, text):
        self.assertIn("    branches: [main]", event_block(text, "pull_request"))
        push = ("    branches: [main, 'coordination/**']" if name == "ci.yml"
                else "    branches: [main]")
        self.assertIn(push, event_block(text, "push"))
        self.assertIn("  workflow_dispatch:", text.splitlines())
        self.assertIn("\npermissions:\n  contents: read\n", text)
        for event in ("pull_request", "push"):
            if name == "ci.yml" and event == "push":
                self.assertNotRegex("\n".join(event_block(text, event)),
                                    r"(?m)^    paths(?:-ignore)?:")
            else:
                self.assertEqual(set(exact_paths(text, event, "paths-ignore")),
                                 set(EXPECTED_PATHS))
        self.assertIn("\njobs:\n", text)
        jobs = text.split("\njobs:\n", 1)[1]
        for job_id, job_name in LEGACY_JOBS[name].items():
            self.assertIn("  " + job_id + ":", jobs.splitlines())
            job = event_block(jobs, job_id)
            self.assertIn("    name: " + job_name, job)
            self.assertIn("    steps:", job)
            if name == "ci.yml" and job_id in CI_REQUIRED_COMMANDS:
                self.assertRegex("\n".join(job), CI_REQUIRED_COMMANDS[job_id])

    def test_each_legacy_exclusion_has_focused_push_and_pr_coverage(self):
        focused = (ROOT / ".github/workflows/dependency-split-checks.yml").read_text()
        expected = set(EXPECTED_PATHS)
        for event in ("pull_request", "push"):
            with self.subTest(event=event):
                self.assertEqual(set(exact_paths(focused, event, "paths")), expected)
                for name in LEGACY_JOBS:
                    legacy = (ROOT / ".github/workflows" / name).read_text()
                    if name == "ci.yml" and event == "push":
                        continue
                    self.assertEqual(
                        set(exact_paths(legacy, event, "paths-ignore")), expected,
                        name + ": ignored paths must retain the same focused coverage")

    def test_only_the_declared_pipeline_files_are_excluded(self):
        for value in EXPECTED_PATHS:
            with self.subTest(path=value):
                self.assertTrue((ROOT / value).is_file(), value + " is missing")
                self.assertFalse(value.startswith(("src/", "release/")))
                self.assertNotIn(value, ("build.gradle", "settings.gradle", "gradle.properties"))
        self.assertEqual(len(EXPECTED_PATHS), len(set(EXPECTED_PATHS)))

    def test_existing_legacy_jobs_and_branch_scope_are_preserved(self):
        for name in LEGACY_JOBS:
            text = (ROOT / ".github/workflows" / name).read_text()
            with self.subTest(workflow=name):
                self.assert_legacy_contract(name, text)

    def test_legacy_contract_allows_action_pin_and_comment_updates(self):
        for name in LEGACY_JOBS:
            text = (ROOT / ".github/workflows" / name).read_text()
            pins = re.sub(r"(?m)(^\s+(?:- )?uses: \S+@)[0-9a-f]{40}[^\n]*",
                          lambda match: match[1] + "e" * 40 + " # updated action release", text)
            comments = text.replace("\njobs:\n", "\n# Maintained by weekly action updates.\njobs:\n")
            for change, updated in (("pins", pins), ("comments", comments)):
                with self.subTest(workflow=name, change=change):
                    self.assertNotEqual(updated, text)
                    self.assert_legacy_contract(name, updated)

    def coordination_workflow_with_command(self, command):
        text = (ROOT / ".github/workflows/ci.yml").read_text()
        job = event_block(text.split("\njobs:\n", 1)[1], "coordination")
        discovery = [line for line in job
                     if line.startswith("        run:") and "unittest" in line]
        self.assertEqual(len(discovery), 1)
        return text.replace(discovery[0], "        run: " + command, 1)

    def test_coordination_contract_allows_supported_discovery_variations(self):
        for interpreter in ("python", "python3"):
            for verbosity in ("", " -v", " --verbose", " -q", " --quiet"):
                with self.subTest(interpreter=interpreter, verbosity=verbosity):
                    command = interpreter + " -m unittest discover -s tests" + verbosity
                    self.assert_legacy_contract(
                        "ci.yml", self.coordination_workflow_with_command(command))

    def test_coordination_contract_rejects_narrowed_or_extended_discovery(self):
        discovery = "python3 -m unittest discover -s tests"
        commands = (
            discovery + " -p test_dependency_split_workflow_contract.py -v",
            discovery + " --pattern test_authorize_release.py -v",
            discovery + " -k coordination -v",
            discovery + " -v extra",
            discovery + " -v && true",
            discovery + " -v; true",
            discovery + " -v || true",
            "python2 -m unittest discover -s tests -v",
            "echo -m unittest discover -s tests -v",
        )
        for command in commands:
            with self.subTest(command=command):
                text = self.coordination_workflow_with_command(command)
                with self.assertRaises(AssertionError):
                    self.assert_legacy_contract("ci.yml", text)

    def test_legacy_contract_rejects_missing_jobs_or_trigger_coverage(self):
        for name, jobs in LEGACY_JOBS.items():
            text = (ROOT / ".github/workflows" / name).read_text()
            changes = [
                text.replace("    branches: [main]", "    branches: [main, 'feature/**']", 1),
                text.replace("  workflow_dispatch:\n", ""),
                text.replace("      - 'docs/dependency-submission-split.md'\n", "", 1),
            ]
            for job_id, job_name in jobs.items():
                changes.extend((
                    text.replace("  " + job_id + ":\n", "  renamed-" + job_id + ":\n", 1),
                    text.replace("    name: " + job_name, "    name: Another job", 1),
                ))
            if name == "ci.yml":
                changes.append(text.replace("    branches: [main, 'coordination/**']\n",
                                            "    branches: [main, 'coordination/**']\n"
                                            "    paths:\n      - 'scripts/release.py'\n"))
                changes.extend(re.sub(pattern, "        run: python3 --version", text)
                               for pattern in CI_REQUIRED_COMMANDS.values())
            for index, changed in enumerate(changes):
                with self.subTest(workflow=name, change=index):
                    self.assertNotEqual(changed, text)
                    with self.assertRaises(AssertionError):
                        self.assert_legacy_contract(name, changed)

    def test_focused_checks_are_read_only_and_select_only_the_new_modules(self):
        text = (ROOT / ".github/workflows/dependency-split-checks.yml").read_text()
        self.assertTrue(text.startswith("name: Dependency split checks\n"))
        self.assertIn("permissions:\n  contents: read\n", text)
        self.assertNotRegex(text, r"(?:contents|actions|id-token):\s*write")
        self.assertIn("    branches: [main]", event_block(text, "pull_request"))
        self.assertIn("    branches: [main, 'verification/round29-dependency-split']",
                      event_block(text, "push"))
        commands = [line.strip()[len("run: "):] for line in text.splitlines()
                    if line.strip().startswith("run: ")]
        self.assertEqual(commands, [
            "python -m unittest discover -s tests -p test_submit_validated_dependency_snapshot.py -v",
            "python -m unittest discover -s tests -p test_generate_dependency_snapshot.py -v",
            "python -m unittest discover -s tests -p test_dependency_split_workflow_contract.py -v",
            "go run github.com/rhysd/actionlint/cmd/actionlint@v1.7.7 -color",
        ])
        self.assertIn("persist-credentials: false", text)

    def test_main_and_coordination_pushes_retain_ci_for_every_changed_path(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        self.assertNotRegex("\n".join(event_block(ci, "push")), r"(?m)^    paths(?:-ignore)?:")
        for branch in ("main", "coordination/topic", "coordination/nested/topic"):
            for path in EXPECTED_PATHS + ["scripts/release.py", "src/main/example.java"]:
                with self.subTest(branch=branch, path=path):
                    self.assertTrue(event_matches(ci, "push", branch, [path]))
        for branch in ("coordination", "coordination-other/topic", "feature/topic", "mc/26.3"):
            with self.subTest(branch=branch):
                self.assertFalse(event_matches(ci, "push", branch, EXPECTED_PATHS))

    def test_focused_coverage_matches_event_branches_and_changed_paths(self):
        focused = (ROOT / ".github/workflows/dependency-split-checks.yml").read_text()
        legacy = {name: (ROOT / ".github/workflows" / name).read_text()
                  for name in LEGACY_JOBS}
        for event, branch in (("pull_request", "main"), ("push", "main"),
                              ("push", "verification/round29-dependency-split")):
            for path in EXPECTED_PATHS:
                with self.subTest(event=event, branch=branch, path=path):
                    self.assertTrue(event_matches(focused, event, branch, [path]))
                    self.assertTrue(event_matches(focused, event, branch, [path, "scripts/release.py"]))
                    for name, text in legacy.items():
                        self.assertEqual(event_matches(text, event, branch, [path]),
                                         name == "ci.yml" and event == "push" and branch == "main")
            self.assertFalse(event_matches(focused, event, branch, ["scripts/release.py"]))
        for text in [focused, *legacy.values()]:
            self.assertFalse(event_matches(text, "pull_request", "mc/26.3", EXPECTED_PATHS))
            self.assertFalse(event_matches(text, "push", "feature/topic", EXPECTED_PATHS))
        for text in legacy.values():
            self.assertTrue(event_matches(text, "pull_request", "main",
                                          [EXPECTED_PATHS[0], "scripts/release.py"]))

    def test_broad_or_duplicate_path_exclusions_are_rejected(self):
        prefix = "on:\n  push:\n    paths-ignore:\n"
        for item in ("src/**", "*", "!src/main", "../source", "/absolute"):
            with self.subTest(path=item):
                with self.assertRaises(ValueError):
                    exact_paths(prefix + "      - " + repr(item) + "\n",
                                "push", "paths-ignore")
        with self.assertRaises(ValueError):
            exact_paths(prefix + "      - 'scripts/one.py'\n      - 'scripts/one.py'\n",
                        "push", "paths-ignore")

    def assert_submission_route(self, text):
        policy_path = ".github/dependency-submission/pr94-producer-policy.json"
        policy = json.loads((ROOT / policy_path).read_text())
        trigger = event_block(text, "workflow_run")
        self.assertIn(f"    workflows: ['{policy['workflow_name']}']", trigger)
        self.assertIn("    types: [completed]", trigger)
        self.assertIn("\npermissions: {}\n", text)
        self.assertNotRegex(text, r"(?m)^\s+(?:continue-on-error|defaults):")
        jobs = text.split("\njobs:\n", 1)[1]
        self.assertEqual(re.findall(r"(?m)^  ([\w-]+):$", jobs), ["admit", "submit"])
        admit = event_block(jobs, "admit")
        submit = event_block(jobs, "submit")
        branches = (
            'mc/26.3', 'fix/maintenance-26.3-verifier-safety',
            'mc/1.21.11', 'fix/maintenance-1.21.11-verifier-safety',
            'mc/26.1-26.2', 'fix/maintenance-26.1-26.2-verifier-safety',
        )
        branch_check = " || ".join(f"github.event.workflow_run.head_branch == '{branch}'"
                                   for branch in branches)
        admission = admit[admit.index("    if: >-") + 1:admit.index("    runs-on: ubuntu-latest")]
        self.assertEqual(" ".join(line.strip() for line in admission),
                         "github.event.workflow_run.conclusion == 'success' && "
                         "github.event.workflow_run.event == 'push' && "
                         "github.event.workflow_run.head_repository.full_name == github.repository && "
                         f"({branch_check})")
        self.assertEqual([line for line in admit if line.lstrip().startswith("if:")], ["    if: >-"])
        self.assertIn("    needs: admit", submit)
        self.assertIn("    if: ${{ needs.admit.result == 'success' }}", submit)

        for job, permission, receipt in (
            (admit, "read", "dependency-admission-receipt.json"),
            (submit, "write", "dependency-submission-receipt.json"),
        ):
            start = job.index("    permissions:")
            self.assertEqual(job[start + 1:job.index("    steps:")],
                             ["      actions: read", f"      contents: {permission}"])
            block = "\n".join(job)
            checkouts = list(re.finditer(r"(?m)^      (?:- |  )uses: actions/checkout@[^\n]+$", block))
            self.assertEqual(len(checkouts), 1)
            checkout = re.split(r"(?m)^      - ", block[checkouts[0].end():], maxsplit=1)[0].splitlines()
            self.assertIn("          ref: ${{ github.workflow_sha }}", checkout)
            self.assertIn("          persist-credentials: false", checkout)
            self.assertIn("          sparse-checkout-cone-mode: false", checkout)
            script = "scripts/submit_validated_dependency_snapshot.py"
            self.assertEqual({line.strip() for line in checkout if line.startswith("            ")},
                             {script, policy_path})
            self.assertIn("          SOURCE_RUN_ID: ${{ github.event.workflow_run.id }}", job)
            self.assertIn("          SOURCE_RUN_ATTEMPT: ${{ github.event.workflow_run.run_attempt }}", job)
            start = job.index("        run: >-")
            end = next(index for index, line in enumerate(job[start + 1:], start + 1)
                       if line.startswith("      - "))
            command = [f"          python -I -B {script}",
                       '          --run-id "$SOURCE_RUN_ID"',
                       '          --expected-run-attempt "$SOURCE_RUN_ATTEMPT"',
                       f"          --producer-policy {policy_path}",
                       f'          --output "$RUNNER_TEMP/{receipt}"']
            if permission == "write":
                command.append("          --submit")
            command.extend(['          --writer-run-id "$GITHUB_RUN_ID"',
                            '          --writer-run-attempt "$GITHUB_RUN_ATTEMPT"',
                            '          --writer-sha "$GITHUB_SHA"'])
            if permission == "write":
                command.append('          --post-intent "$RUNNER_TEMP/dependency-submission-post-intent"')
                self.assertIn("        if: ${{ always() && (steps.receipt-retention.outcome != 'success' || "
                              "steps.receipt-retention.outputs.retain == 'true') }}", job)
                self.assertIn("          if-no-files-found: error", job)
            self.assertEqual(job[start + 1:end], command)

        classification = [
            '      - name: Determine whether a new submission receipt needs retention',
            '        id: receipt-retention',
            '        if: ${{ always() }}',
            '        shell: bash',
            '        run: |',
            '          if [[ "$GITHUB_RUN_ATTEMPT" == 1 || -f "$RUNNER_TEMP/dependency-submission-post-intent" ]]; then',
            "            printf 'retain=true\\n' >> \"$GITHUB_OUTPUT\"",
            '          else',
            "            printf 'retain=false\\n' >> \"$GITHUB_OUTPUT\"",
            '          fi',
        ]
        index = submit.index(classification[0])
        self.assertEqual(submit[index:index + len(classification)], classification)

    def test_writer_waits_for_read_only_exact_source_admission(self):
        workflow = ROOT / ".github/workflows/dependency-split-submit.yml"
        self.assert_submission_route(workflow.read_text())

    @unittest.skipUnless(shutil.which('bash'), 'bash is required by the hosted writer job')
    def test_receipt_retention_classifies_first_recovery_and_new_post_attempts(self):
        workflow = (ROOT / ".github/workflows/dependency-split-submit.yml").read_text()
        step = workflow.split('      - name: Determine whether a new submission receipt needs retention\n', 1)[1]
        body = step.split('        run: |\n', 1)[1].split('      - name:', 1)[0]
        command = textwrap.dedent(body)
        for attempt, intent, expected in (('1', False, 'true'), ('2', False, 'false'), ('2', True, 'true')):
            with tempfile.TemporaryDirectory() as directory, self.subTest(attempt=attempt, intent=intent):
                root = Path(directory)
                output = root / 'output'
                if intent:
                    (root / 'dependency-submission-post-intent').write_bytes(b'fixture')
                subprocess.run([shutil.which('bash'), '-c', command], check=True,
                               env={'GITHUB_RUN_ATTEMPT': attempt, 'RUNNER_TEMP': str(root),
                                    'GITHUB_OUTPUT': str(output)},
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                self.assertEqual(output.read_text(encoding='ascii'), 'retain=' + expected + '\n')

    def test_submission_route_rejects_bypasses(self):
        workflow = ROOT / ".github/workflows/dependency-split-submit.yml"
        text = workflow.read_text()
        for old, new in (
            ("    needs: admit\n", ""),
            ("needs.admit.result == 'success'", "always()"),
            ("      contents: read", "      contents: write"),
            ("          ref: ${{ github.workflow_sha }}",
             "          ref: ${{ github.event.workflow_run.head_sha }}"),
            ('--output "$RUNNER_TEMP/dependency-admission-receipt.json"',
             '--output "$RUNNER_TEMP/dependency-admission-receipt.json"\n          --submit'),
            ('--post-intent "$RUNNER_TEMP/dependency-submission-post-intent"', ''),
            ("steps.receipt-retention.outputs.retain == 'true'", 'github.run_attempt == 1'),
            ("steps.receipt-retention.outcome != 'success' || ", ''),
            ('|| -f "$RUNNER_TEMP/dependency-submission-post-intent"', ''),
            ("        run: >-", "        if: false\n        run: >-"),
            ("    timeout-minutes: 10", "    continue-on-error: true\n    timeout-minutes: 10"),
        ):
            with self.subTest(changed=old):
                self.assertIn(old, text)
                with self.assertRaises(AssertionError):
                    self.assert_submission_route(text.replace(old, new, 1))

    def test_pilot_runs_only_for_its_branch_and_generation_inputs(self):
        workflow = ".github/workflows/round29-dependency-split.yml"
        text = (ROOT / workflow).read_text()
        inputs = {workflow, "scripts/generate_dependency_snapshot.py",
                  "verification/round29-sources/pr94-candidate.bundle"}
        self.assertEqual(set(exact_paths(text, "push", "paths")), inputs)
        for path in inputs:
            with self.subTest(path=path):
                self.assertTrue(event_matches(text, "push", "verification/round29-dependency-split", [path]))
                for branch in ("main", "mc/26.3"):
                    self.assertFalse(event_matches(text, "push", branch, [path]))
        self.assertFalse(event_matches(text, "push", "verification/round29-dependency-split",
                                       ["scripts/submit_validated_dependency_snapshot.py"]))
        self.assertIn("permissions:\n  contents: read\n", text)
        self.assertNotRegex(text, r"(?m)^\s+\w[\w-]*:\s*write\s*$")
        self.assertIn("          --mode isolated-pilot", text.splitlines())


if __name__ == "__main__":
    unittest.main()
