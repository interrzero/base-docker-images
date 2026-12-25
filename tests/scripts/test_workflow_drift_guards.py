"""Drift guards for three GitHub Actions workflows.

Each test reads a workflow file as plain text (CI has no PyYAML) and pins a
behaviour that has regressed before:

- publish-base-images.yml, generate-matrix, pull_request path of the "Set Tag
  and Detect Image" step: the full changed-path list keeps deletions (a
  deleted file an image still COPYs must reach the owners mapping), while the
  Dockerfile pick skips them (a deleted Dockerfile cannot be built).
- daily-scan-and-rebuild.yml: rebuild tags are annotated, and no rebuild
  cooldown (env knobs or dispatch inputs) has come back.
- manual-build-trigger.yml: the retired force_all option has not come back.

Each workflow path can be overridden with an environment variable so the
tests can be pointed at another copy of the file:
PUBLISH_WORKFLOW_FILE, DAILY_SCAN_WORKFLOW_FILE, MANUAL_TRIGGER_WORKFLOW_FILE.

Run: python3 -m unittest discover -s tests/scripts -v
"""

from __future__ import annotations

import os
import pathlib
import re
import textwrap
import unittest

WORKFLOWS = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows"


def workflow_path(env_var: str, filename: str) -> pathlib.Path:
    override = os.environ.get(env_var)
    return pathlib.Path(override) if override else WORKFLOWS / filename


def read_workflow(env_var: str, filename: str) -> str:
    return workflow_path(env_var, filename).read_text(encoding="utf-8")


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def steps(text: str) -> list[tuple[str, list[str]]]:
    """Return (name, lines) for every `- name:` step in the file.

    A step runs from its `- name:` line to the next non-blank line indented
    at or above the `- name:` line (the next step, or the next job key).
    """
    lines = text.splitlines()
    found = []
    for index, line in enumerate(lines):
        match = re.match(r"^(\s*)- name:\s*(.*)$", line)
        if not match:
            continue
        base = len(match.group(1))
        block = [line]
        for following in lines[index + 1 :]:
            if following.strip() and indent_of(following) <= base:
                break
            block.append(following)
        found.append((match.group(2).strip(), block))
    return found


def run_script(step_lines: list[str]) -> str:
    """Return the de-indented body of the step's `run: |` block ('' if none)."""
    for index, line in enumerate(step_lines):
        if re.match(r"^\s*run:\s*\|\s*$", line):
            key_indent = indent_of(line)
            body = []
            for following in step_lines[index + 1 :]:
                if following.strip() and indent_of(following) <= key_indent:
                    break
                body.append(following)
            while body and not body[-1].strip():
                body.pop()
            return textwrap.dedent("\n".join(body)) + "\n"
    return ""


def code_lines(script: str) -> list[str]:
    """Non-blank, non-comment lines of a shell script, stripped."""
    return [
        line.strip()
        for line in script.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def pull_request_branch(script: str) -> list[str]:
    """Lines of the `if [ "$EVENT_NAME" == "pull_request" ]` branch body."""
    lines = script.splitlines()
    for index, line in enumerate(lines):
        if re.search(r'if \[\s*"\$EVENT_NAME"\s*==?\s*"pull_request"\s*\]', line):
            base = indent_of(line)
            body = []
            for following in lines[index + 1 :]:
                if following.strip() and indent_of(following) <= base:
                    break
                body.append(following)
            return body
    return []


def is_tag_creation(line: str) -> bool:
    """True for a `git tag` command that creates a tag (not a list/delete)."""
    match = re.search(r"\bgit tag\b(.*)$", line)
    if not match:
        return False
    args = match.group(1).split()
    return not any(arg in ("-l", "--list", "-d", "--delete", "-v") for arg in args)


def rebuild_tag_step(text: str) -> tuple[str, list[str]]:
    for name, block in steps(text):
        if any(is_tag_creation(line) for line in code_lines(run_script(block))):
            return name, block
    return "", []


class PublishWorkflowPullRequestDiffTest(unittest.TestCase):
    def test_pr_changed_files_keep_deletions_and_dockerfile_pick_skips_them(self):
        text = read_workflow("PUBLISH_WORKFLOW_FILE", "publish-base-images.yml")
        matching = [
            block
            for name, block in steps(text)
            if name.startswith("Set Tag and Detect Image")
        ]
        self.assertEqual(len(matching), 1, "expected one 'Set Tag and Detect Image' step")
        branch = code_lines("\n".join(pull_request_branch(run_script(matching[0]))))
        self.assertTrue(branch, "no pull_request branch found in the step's run script")

        changed = [
            line
            for line in branch
            if line.startswith("changed_files=") and "git diff" in line
        ]
        self.assertEqual(len(changed), 1, f"changed_files git diff lines: {changed}")
        self.assertIn("git diff --name-only", changed[0])
        # Deleted paths must still reach the owners mapping, so no filter here.
        self.assertNotIn("--diff-filter", changed[0])

        # The first modified_dockerfile= assignment is the pick from the diff;
        # later assignments are fallbacks from the owners mapping.
        picked = [line for line in branch if line.startswith("modified_dockerfile=")]
        self.assertTrue(picked, "no modified_dockerfile= assignment found")
        # A deleted Dockerfile can never be built, so it is never the pick.
        self.assertTrue(
            "git diff --name-only" in picked[0] and "--diff-filter=d" in picked[0],
            f"Dockerfile pick does not skip deletions: {picked[0]}",
        )


class DailyScanWorkflowTest(unittest.TestCase):
    def setUp(self):
        self.text = read_workflow(
            "DAILY_SCAN_WORKFLOW_FILE", "daily-scan-and-rebuild.yml"
        )

    def test_rebuild_tags_are_annotated(self):
        name, block = rebuild_tag_step(self.text)
        self.assertTrue(name, "no step creates a git tag")
        creations = [
            line for line in code_lines(run_script(block)) if is_tag_creation(line)
        ]
        for line in creations:
            args = re.search(r"\bgit tag\b(.*)$", line).group(1).split()
            self.assertTrue(
                "-a" in args or "--annotate" in args, f"lightweight tag: {line}"
            )
            self.assertTrue(
                "-m" in args or "--message" in args, f"tag without a message: {line}"
            )
            self.assertIsNone(
                re.search(r'\bgit tag\s+"\$\{?new_tag\}?"\s*$', line),
                f"bare lightweight tag: {line}",
            )

    def test_no_rebuild_cooldown_remains(self):
        for knob in (
            "REBUILD_COOLDOWN_HOURS",
            "CRITICAL_COOLDOWN_HOURS",
            "ignore_cooldown",
            "force_rebuild",
        ):
            self.assertFalse(knob in self.text, f"cooldown knob still present: {knob}")
        lines = self.text.splitlines()
        dispatch = [i for i, line in enumerate(lines) if line.strip().startswith("workflow_dispatch:")]
        self.assertEqual(len(dispatch), 1, "expected one workflow_dispatch trigger")
        line = lines[dispatch[0]]
        self.assertNotIn("inputs", line)
        for following in lines[dispatch[0] + 1 :]:
            if following.strip() and indent_of(following) <= indent_of(line):
                break
            self.assertFalse(
                following.strip().startswith("inputs:"),
                "workflow_dispatch declares inputs",
            )


class ManualBuildTriggerWorkflowTest(unittest.TestCase):
    def test_force_all_is_gone(self):
        text = read_workflow("MANUAL_TRIGGER_WORKFLOW_FILE", "manual-build-trigger.yml")
        self.assertFalse("force_all" in text, "force_all still present")


if __name__ == "__main__":
    unittest.main()
