"""Tests for scripts/select-pr-images.sh.

The publish workflow asks this script which images a pull request must build,
test and scan. It used to keep only the FIRST changed Dockerfile, so a pull
request that changed two of them (a Renovate base-digest update changes every
Dockerfile that shares the digest, and automerges) built one image and merged
the other untested; a break in the second showed up only after the merge.

Each test builds a small throwaway repository tree, copies the real selection
scripts into it, feeds a list of changed paths on stdin and checks the image
names printed on stdout. No network, no git, no Docker.

Run: python3 -m unittest discover -s tests/scripts -v
"""

from __future__ import annotations

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SELECT = REPO / "scripts" / "select-pr-images.sh"
INPUTS = REPO / "scripts" / "image-build-inputs.sh"
WORKFLOW = REPO / ".github" / "workflows" / "publish-base-images.yml"

# Two images that COPY the same helper, as both nodejs images COPY
# scripts/harden-node-vendor.js; one with no COPY at all; the FIPS image the
# shared-input path prefers; and a retired image name.
DOCKERFILES = {
    "alpha-base": "FROM scratch\nCOPY scripts/harden-x.js /x.js\n",
    "beta-base": "FROM scratch\nCOPY scripts/harden-x.js /x.js\n",
    "gamma-base": "FROM scratch\n",
    "fips-140-3": "FROM scratch\n",
    "go-base": "FROM scratch\n",
}


class SelectPrImagesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="select-pr-images-"))
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / "scripts").mkdir()
        (self.root / "tests" / "container-structure").mkdir(parents=True)
        for image, body in DOCKERFILES.items():
            (self.root / ("Dockerfile." + image)).write_text(body)
            (self.root / "tests" / "container-structure" / (image + ".yaml")).write_text(
                "schemaVersion: 2.0.0\n"
            )
        (self.root / "scripts" / "harden-x.js").write_text("// helper\n")
        (self.root / "scripts" / "check-thing.sh").write_text("#!/bin/sh\n")
        (self.root / ".trivyignore.yaml").write_text("vulnerabilities: []\n")
        (self.root / "README.md").write_text("docs\n")
        shutil.copy(SELECT, self.root / "scripts" / SELECT.name)
        shutil.copy(INPUTS, self.root / "scripts" / INPUTS.name)

    def select(self, *paths: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(self.root / "scripts" / SELECT.name)],
            input="".join(p + "\n" for p in paths),
            cwd=self.root,
            capture_output=True,
            text=True,
            check=False,
        )

    def assertSelects(self, paths: list[str], expected: list[str]) -> None:
        result = self.select(*paths)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), expected, result.stderr)

    # The defect: two changed Dockerfiles must build both images.
    def test_two_changed_dockerfiles_select_both(self) -> None:
        self.assertSelects(["Dockerfile.alpha-base", "Dockerfile.beta-base"], ["alpha-base", "beta-base"])

    def test_one_changed_dockerfile_selects_one(self) -> None:
        self.assertSelects(["Dockerfile.alpha-base", "README.md"], ["alpha-base"])

    # Unchanged behavior: a shared input alone builds the one representative
    # image (fips-140-3 when present), as the inline workflow logic did.
    def test_shared_input_alone_selects_the_representative(self) -> None:
        self.assertSelects([".trivyignore.yaml"], ["fips-140-3"])

    def test_shared_gate_script_alone_selects_the_representative(self) -> None:
        self.assertSelects(["scripts/check-thing.sh"], ["fips-140-3"])

    def test_composite_action_alone_selects_the_representative(self) -> None:
        self.assertSelects([".github/actions/setup-docker/action.yml"], ["fips-140-3"])

    # The release-tag workflow is a shared build input too (it decides which
    # tags are cut after merge), so changing only it builds the representative.
    def test_create_release_tag_alone_selects_the_representative(self) -> None:
        self.assertSelects([".github/workflows/create-release-tag.yml"], ["fips-140-3"])

    # A leading "./" is the same path in the shared-input fallback as well.
    def test_dot_slash_composite_action_selects_the_representative(self) -> None:
        self.assertSelects(["./.github/actions/setup-docker/action.yml"], ["fips-140-3"])

    def test_shared_input_without_fips_selects_first_image(self) -> None:
        (self.root / "Dockerfile.fips-140-3").unlink()
        (self.root / "tests" / "container-structure" / "fips-140-3.yaml").unlink()
        self.assertSelects([".trivyignore.yaml"], ["alpha-base"])

    # Unchanged behavior: a changed Dockerfile wins over a shared input, so
    # the shared input does not add its representative image.
    def test_dockerfile_and_shared_input_select_the_dockerfile_image(self) -> None:
        self.assertSelects(["Dockerfile.gamma-base", ".trivyignore.yaml"], ["gamma-base"])

    def test_two_changed_configs_select_both(self) -> None:
        self.assertSelects(
            ["tests/container-structure/alpha-base.yaml", "tests/container-structure/gamma-base.yaml"],
            ["alpha-base", "gamma-base"],
        )

    def test_own_test_config_selects_its_image(self) -> None:
        self.assertSelects(["tests/container-structure/gamma-base.yaml"], ["gamma-base"])

    def test_dockerfile_and_another_images_config_select_both(self) -> None:
        self.assertSelects(
            ["Dockerfile.alpha-base", "tests/container-structure/gamma-base.yaml"],
            ["alpha-base", "gamma-base"],
        )

    # A COPYed input owned by several images (as scripts/harden-node-vendor.js
    # is by both nodejs images) changes what EVERY one of them contains, so it
    # builds all of them. The inline workflow logic built the first owner only,
    # and the second image merged untested.
    def test_input_copied_by_two_images_selects_every_owner(self) -> None:
        self.assertSelects(["scripts/harden-x.js"], ["alpha-base", "beta-base"])

    # A changed Dockerfile does not hide a COPYed input: the owners of the
    # input are added to the Dockerfile's image.
    def test_dockerfile_and_copied_input_select_all_of_them(self) -> None:
        self.assertSelects(
            ["Dockerfile.gamma-base", "scripts/harden-x.js"],
            ["alpha-base", "beta-base", "gamma-base"],
        )

    # A shared input next to a COPYed input adds neither the representative
    # image nor the whole fleet: only the COPY owners build.
    def test_copied_input_and_shared_input_select_only_the_copy_owners(self) -> None:
        self.assertSelects(["scripts/harden-x.js", ".trivyignore.yaml"], ["alpha-base", "beta-base"])

    def test_unowned_path_selects_nothing(self) -> None:
        self.assertSelects(["README.md", ".github/workflows/other.yml"], [])

    # One image named three times (its Dockerfile, its test config and a
    # COPYed input), next to a second owner of that input: exactly the shape of
    # a pull request that adds an image which COPYs a shared helper. Each image
    # must be printed once, or the workflow matrix builds it twice.
    def test_image_named_three_ways_is_printed_once(self) -> None:
        self.assertSelects(
            [
                "Dockerfile.alpha-base",
                "tests/container-structure/alpha-base.yaml",
                "scripts/harden-x.js",
            ],
            ["alpha-base", "beta-base"],
        )

    # A leading "./" is the same path; it must not hide the image.
    def test_dot_slash_dockerfile_selects_its_image(self) -> None:
        self.assertSelects(["./Dockerfile.alpha-base"], ["alpha-base"])

    def write_helper(self, body: str) -> None:
        (self.root / "scripts" / INPUTS.name).write_text(body)

    # A broken helper must fail the selection, never read as "nothing to
    # build": an empty selection merges the pull request untested.
    def test_failing_helper_fails_closed(self) -> None:
        self.write_helper("exit 3\n")
        result = self.select("scripts/harden-x.js")
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

    # The test above dies at the "shared" call, before any "owners" call. This
    # helper answers "shared" and fails only "owners", and a changed Dockerfile
    # keeps rule 2 (which calls owners again) out of the way, so only the rule
    # 1b owners call can stop the script. Swallowing its failure would print
    # gamma-base alone and skip the copy owners.
    def test_failing_owners_call_fails_closed(self) -> None:
        self.write_helper('case "$1" in shared) exit 0 ;; esac\nexit 3\n')
        result = self.select("Dockerfile.gamma-base", "scripts/harden-x.js")
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")

    def test_deprecated_image_is_never_selected(self) -> None:
        self.assertSelects(["Dockerfile.go-base"], [])
        self.assertSelects(["Dockerfile.go-base", "Dockerfile.alpha-base"], ["alpha-base"])
        # Every retired name, each with a Dockerfile on disk so the retired
        # list (not the missing-Dockerfile rule) is what drops it.
        for retired in ("nodejs-base", "python-base"):
            (self.root / ("Dockerfile." + retired)).write_text("FROM scratch\n")
            self.assertSelects(["Dockerfile." + retired], [])
            self.assertSelects(
                ["Dockerfile." + retired, "Dockerfile.alpha-base"], ["alpha-base"]
            )

    def test_deleted_dockerfile_selects_nothing(self) -> None:
        self.assertSelects(["Dockerfile.removed-base"], [])

    def test_unsafe_image_name_fails_closed(self) -> None:
        (self.root / "Dockerfile.bad;name").write_text("FROM scratch\n")
        result = self.select("Dockerfile.bad;name", "Dockerfile.alpha-base")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("bad;name", result.stdout)

    # A name must start with a letter or digit: "-x" would read as an option
    # to the tools it reaches, ".hidden" as a dot file.
    def test_name_not_starting_alphanumeric_fails_closed(self) -> None:
        for bad in ("-x", ".hidden"):
            with self.subTest(name=bad):
                (self.root / ("Dockerfile." + bad)).write_text("FROM scratch\n")
                result = self.select("Dockerfile." + bad, "Dockerfile.alpha-base")
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn(bad, result.stdout.split())

    def git(self, *args: str) -> str:
        # Global and system git config are switched off so a developer's
        # signing, hooks or diff.renames setting cannot change the result.
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
        }
        result = subprocess.run(
            [
                "git",
                "-c", "user.name=test",
                "-c", "user.email=test@example.invalid",
                "-c", "commit.gpgsign=false",
                *args,
            ],
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout

    # Why the workflow's diff needs --no-renames: renaming a COPYed input
    # without editing the Dockerfiles that still COPY the old name breaks
    # their build. With rename detection on (git's default), the diff lists
    # only the NEW name, which no image owns, so nothing builds and the break
    # merges green. With --no-renames the old name is listed too, its owners
    # are selected and the PR build fails where it should.
    def test_renamed_copied_input_selects_its_owners_only_without_rename_detection(self) -> None:
        self.git("init", "-q")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.git("mv", "scripts/harden-x.js", "scripts/harden-y.js")
        self.git("commit", "-q", "-m", "rename")
        default = [p for p in self.git("diff", "--name-only", "HEAD~1", "HEAD").splitlines() if p]
        no_renames = [
            p for p in self.git("diff", "--name-only", "--no-renames", "HEAD~1", "HEAD").splitlines() if p
        ]
        self.assertEqual(default, ["scripts/harden-y.js"])
        self.assertSelects(default, [])
        self.assertSelects(no_renames, ["alpha-base", "beta-base"])


class SelectionDiffInWorkflowTest(unittest.TestCase):
    # Pins the flag on the real workflow: every git diff that feeds
    # select-pr-images.sh must turn rename detection off (see the rename test
    # above for why). Fails if no such line exists, so it cannot pass vacuously.
    def test_workflow_selection_diff_disables_rename_detection(self) -> None:
        lines = [
            line.strip()
            for line in WORKFLOW.read_text().splitlines()
            if "select-pr-images.sh" in line and "git diff" in line
        ]
        self.assertTrue(lines, "no git diff feeding select-pr-images.sh found in " + str(WORKFLOW))
        for line in lines:
            self.assertIn("--no-renames", line, line)


if __name__ == "__main__":
    unittest.main()
