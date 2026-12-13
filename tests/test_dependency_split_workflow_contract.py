"""Verify that pipeline-only migration changes retain explicit focused coverage.

This reads workflow text and repository files only. It does not run legacy
security exercises, product builds, network probes, or a snapshot submission.
"""
import ast
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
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
LEGACY_BODY_SHA256 = {
    "ci.yml": "e29f3e48fb425834b825697531fe0a46fb99c685ad5cea4a3b5da9016da70ca5",
    "credential-guard-tests.yml": "61f7f1500ba5a7e571b242d58c0ae76d16f2afcaf406cfe8a5c02f2a57204b26",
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


def without_triggers(text):
    start = text.index("\non:\n") + 1
    end = text.index("\npermissions:\n", start) + 1
    return text[:start] + text[end:]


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
    def test_each_legacy_exclusion_has_focused_push_and_pr_coverage(self):
        focused = (ROOT / ".github/workflows/dependency-split-checks.yml").read_text()
        expected = set(EXPECTED_PATHS)
        for event in ("pull_request", "push"):
            with self.subTest(event=event):
                self.assertEqual(set(exact_paths(focused, event, "paths")), expected)
                for name in LEGACY_BODY_SHA256:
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
        for name, digest in LEGACY_BODY_SHA256.items():
            text = (ROOT / ".github/workflows" / name).read_text()
            with self.subTest(workflow=name):
                self.assertEqual(hashlib.sha256(without_triggers(text).encode()).hexdigest(), digest)
                self.assertIn("    branches: [main]", event_block(text, "pull_request"))
                push = ("    branches: [main, 'coordination/**']" if name == "ci.yml"
                        else "    branches: [main]")
                self.assertIn(push, event_block(text, "push"))
                self.assertIn("  workflow_dispatch:", text.splitlines())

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
                  for name in LEGACY_BODY_SHA256}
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

    def test_writer_checks_out_only_trusted_controls_for_completed_producer(self):
        workflow = ROOT / ".github/workflows/dependency-split-submit.yml"
        policy_path = ".github/dependency-submission/pr94-producer-policy.json"
        policy = json.loads((ROOT / policy_path).read_text())
        text = workflow.read_text()
        trigger = event_block(text, "workflow_run")
        self.assertIn(f"    workflows: ['{policy['workflow_name']}']", trigger)
        self.assertIn("    types: [completed]", trigger)
        self.assertIn("\npermissions: {}\n", text)
        self.assertIn("\n    permissions:\n      actions: read\n      contents: write\n", text)

        checkout_steps = list(re.finditer(r"(?m)^      (?:- |  )uses: actions/checkout@[^\n]+$", text))
        self.assertEqual(len(checkout_steps), 1)
        checkout = re.split(r"(?m)^      - ", text[checkout_steps[0].end():], maxsplit=1)[0].splitlines()
        self.assertIn("          ref: ${{ github.workflow_sha }}", checkout)
        self.assertIn("          persist-credentials: false", checkout)
        self.assertIn("          sparse-checkout-cone-mode: false", checkout)
        self.assertEqual({line.strip() for line in checkout if line.startswith("            ")},
                         {"scripts/submit_validated_dependency_snapshot.py", policy_path})
        self.assertIn('          --expected-run-attempt "$SOURCE_RUN_ATTEMPT"', text.splitlines())
        self.assertIn("          SOURCE_RUN_ATTEMPT: ${{ github.event.workflow_run.run_attempt }}",
                      text.splitlines())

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
