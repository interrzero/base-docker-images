"""Drift guards for three GitHub Actions workflows.

Each test reads a workflow file as plain text (CI has no PyYAML) and pins a
behaviour that has regressed before:

- publish-base-images.yml, generate-matrix, pull_request path of the "Set Tag
  and Detect Image" step: the step's run script is extracted and executed
  with bash against a throwaway git repository. A pull request that deletes
  a file an image still COPYs must select that image (the deletion reaches
  the owners mapping), while a pull request that deletes a Dockerfile must
  not select it (a deleted Dockerfile cannot be built).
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
import shutil
# subprocess runs only git and bash, on fixed argv lists with no shell.
import subprocess  # nosec B404
import tempfile
import textwrap
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
BUILD_INPUTS_SCRIPT = REPO_ROOT / "scripts" / "image-build-inputs.sh"
SUBPROCESS_TIMEOUT = 60
PR_REF = "refs/pull/1/merge"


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


def hermetic_env() -> dict[str, str]:
    """Environment for fixture git/bash runs, isolated from the caller's git.

    Every inherited GIT_* variable is dropped (inside a git hook GIT_DIR or
    GIT_INDEX_FILE would aim the fixture commands at the real repository), and
    global/system git config is ignored so signing, hooks or templates from
    the workstation cannot leak in.
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    return env


def set_tag_script(text: str) -> str:
    """The de-indented run script of the generate-matrix 'Set Tag' step."""
    matching = [
        block
        for name, block in steps(text)
        if name.startswith("Set Tag and Detect Image")
    ]
    if len(matching) != 1:
        raise AssertionError(
            f"expected one 'Set Tag and Detect Image' step, found {len(matching)}"
        )
    script = run_script(matching[0])
    if not script.strip():
        raise AssertionError("the 'Set Tag and Detect Image' step has no run: | block")
    return script


@unittest.skipUnless(
    shutil.which("git") and shutil.which("bash"),
    "git and bash are required to execute the workflow step",
)
class PublishWorkflowPullRequestDiffTest(unittest.TestCase):
    """Execute the PR branch of the 'Set Tag' step against a fixture repo.

    Fixture (commit BASE): Dockerfile.alpha COPYs scripts/alpha-input.sh,
    Dockerfile.beta COPYs nothing, plus the real scripts/image-build-inputs.sh
    that the step calls for the owners mapping.
    """

    def setUp(self):
        text = read_workflow("PUBLISH_WORKFLOW_FILE", "publish-base-images.yml")
        self.script = set_tag_script(text)
        self.env = hermetic_env()
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="set-tag-step-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.script_file = self.tmp / "set-tag-step.sh"
        self.script_file.write_text(self.script, encoding="utf-8")

    def git(self, repo: pathlib.Path, *args: str) -> str:
        # Fixed git argv, no shell.
        result = subprocess.run(  # nosec B603 B607
            ["git", "-C", str(repo), *args],
            env=self.env,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT,
            check=False,
        )
        self.assertEqual(
            result.returncode, 0, f"git {' '.join(args)} failed: {result.stderr}"
        )
        return result.stdout.strip()

    def make_repo(self, name: str) -> tuple[pathlib.Path, str]:
        """Create the fixture repository and return (path, BASE sha)."""
        repo = self.tmp / name
        (repo / "scripts").mkdir(parents=True)
        self.git(repo, "init", "-q")
        self.git(repo, "config", "user.name", "Fixture")
        self.git(repo, "config", "user.email", "fixture@example.invalid")
        self.git(repo, "config", "commit.gpgsign", "false")
        # copy2 keeps the tracked file's executable mode (100755), which the
        # workflow step needs to call ./scripts/image-build-inputs.sh.
        shutil.copy2(BUILD_INPUTS_SCRIPT, repo / "scripts" / "image-build-inputs.sh")
        (repo / "scripts" / "alpha-input.sh").write_text(
            "#!/bin/sh\necho alpha\n", encoding="utf-8"
        )
        (repo / "Dockerfile.alpha").write_text(
            "FROM scratch\nCOPY scripts/alpha-input.sh /usr/local/bin/alpha-input.sh\n",
            encoding="utf-8",
        )
        (repo / "Dockerfile.beta").write_text("FROM scratch\n", encoding="utf-8")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-m", "BASE")
        return repo, self.git(repo, "rev-parse", "HEAD")

    def run_pr_step(
        self, delete_path: str, rename_to: str = ""
    ) -> tuple[dict[str, str], str]:
        """Delete (or rename) one path in a HEAD commit, run the step, return its outputs."""
        label = (delete_path + "-" + rename_to).replace("/", "_")
        repo, base = self.make_repo(label)
        if rename_to:
            self.git(repo, "mv", delete_path, rename_to)
            self.git(repo, "commit", "-q", "-m", f"rename {delete_path}")
        else:
            self.git(repo, "rm", "-q", delete_path)
            self.git(repo, "commit", "-q", "-m", f"delete {delete_path}")
        head = self.git(repo, "rev-parse", "HEAD")
        output_file = self.tmp / f"{label}.out"
        output_file.write_text("", encoding="utf-8")
        env = dict(self.env)
        env.update(
            {
                "EVENT_NAME": "pull_request",
                "GITHUB_REF_NAME_FULL": PR_REF,
                "PR_BASE_SHA": base,
                "HEAD_SHA": head,
                "GITHUB_OUTPUT": str(output_file),
            }
        )
        # Actions runs a run: block with no shell: key as `bash -e {0}`.
        # Fixed bash argv, no shell.
        result = subprocess.run(  # nosec B603 B607
            ["bash", "-e", str(self.script_file)],
            cwd=repo,
            env=env,
            capture_output=True,
            text=True,
            timeout=SUBPROCESS_TIMEOUT,
            check=False,
        )
        log = (
            f"rc={result.returncode}\nstdout:\n{result.stdout}\n"
            f"stderr:\n{result.stderr}\nGITHUB_OUTPUT:\n"
            f"{output_file.read_text(encoding='utf-8')}"
        )
        self.assertEqual(result.returncode, 0, f"step failed\n{log}")
        outputs = {}
        for line in output_file.read_text(encoding="utf-8").splitlines():
            key, _, value = line.partition("=")
            outputs[key] = value
        return outputs, log

    def test_pr_deleted_input_selects_owner_and_deleted_dockerfile_is_skipped(self):
        # Case A: deleting a file an image still COPYs must build that image,
        # so the broken COPY fails on the PR instead of after merge.
        outputs, log = self.run_pr_step("scripts/alpha-input.sh")
        self.assertEqual(outputs.get("dockerfile_found"), "true", log)
        self.assertEqual(outputs.get("tag"), "release/alpha/v0.0.0-pr", log)

        # Case B: a deleted Dockerfile cannot be built, so nothing is selected.
        outputs, log = self.run_pr_step("Dockerfile.beta")
        self.assertEqual(outputs.get("dockerfile_found"), "false", log)
        self.assertEqual(outputs.get("tag"), PR_REF, log)

        # Case C: renaming a file an image still COPYs must build that image
        # too (rename detection would list only the new path, which no image
        # owns, and the broken COPY would first fail after merge).
        outputs, log = self.run_pr_step("scripts/alpha-input.sh", "scripts/alpha-moved.sh")
        self.assertEqual(outputs.get("dockerfile_found"), "true", log)
        self.assertEqual(outputs.get("tag"), "release/alpha/v0.0.0-pr", log)

        # Case D: retiring a Dockerfile by renaming it to deprecated.* (as
        # fips-base was) selects nothing.
        outputs, log = self.run_pr_step("Dockerfile.beta", "deprecated.Dockerfile.beta")
        self.assertEqual(outputs.get("dockerfile_found"), "false", log)
        self.assertEqual(outputs.get("tag"), PR_REF, log)

        # Secondary text check: the Dockerfile pick filters deletions itself.
        branch = code_lines("\n".join(pull_request_branch(self.script)))
        picked = [line for line in branch if line.startswith("modified_dockerfile=")]
        self.assertTrue(picked, "no modified_dockerfile= assignment found")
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
        # Each created tag must also be pushed, or the rebuild never publishes.
        code = code_lines(run_script(block))
        self.assertTrue(
            any(re.search(r'\bgit push\b.*"\$\{?new_tag\}?"', line) for line in code),
            "the rebuild step creates a tag but never pushes it",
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

    def test_rebuild_loop_is_best_effort_and_failures_fail_the_job(self):
        # One image's failed tag or push must not stop the rebuild of the
        # others; the failures must still fail the run, in a last step.
        _name, block = rebuild_tag_step(self.text)
        code = code_lines(run_script(block))
        guarded = [
            line for line in code
            if line.startswith("if ") and "git push" in line and line.rstrip().endswith("then")
        ]
        self.assertTrue(guarded, "the tag push is not guarded: a failure would abort the loop")
        self.assertTrue(
            any("failed_rebuilds=" in line and "GITHUB_OUTPUT" in line for line in code),
            "failed rebuilds are not exported as a step output",
        )
        self.assertIn(
            "if: always() && steps.scan_check_rebuild.outputs.failed_rebuilds != ''",
            self.text,
            "no final always() step fails the job on failed rebuilds",
        )

    def test_scan_and_rebuild_runs_only_on_default_branch(self):
        # The job pushes release/** tags with PAT_TOKEN; a dispatch from any
        # other branch must not tag that branch's unreviewed commit.
        lines = self.text.splitlines()
        starts = [i for i, line in enumerate(lines) if line.rstrip() == "  scan_and_rebuild:"]
        self.assertEqual(len(starts), 1, "expected one scan_and_rebuild job")
        guard = None
        for following in lines[starts[0] + 1 :]:
            if following.strip() and indent_of(following) <= 2:
                break
            if indent_of(following) == 4 and following.strip().startswith("if:"):
                guard = following.strip()
                break
        self.assertIsNotNone(guard, "scan_and_rebuild has no job-level if: guard")
        self.assertIn("github.ref == 'refs/heads/main'", guard)


class ManualBuildTriggerWorkflowTest(unittest.TestCase):
    def test_force_all_is_gone(self):
        text = read_workflow("MANUAL_TRIGGER_WORKFLOW_FILE", "manual-build-trigger.yml")
        self.assertFalse("force_all" in text, "force_all still present")


if __name__ == "__main__":
    unittest.main()
