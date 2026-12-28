"""Tests for scripts/read-signing-handoff.sh.

publish_image writes a signing handoff (files digest, tags, image-exists)
that sign_and_attest downloads and re-exposes as step outputs. The reader
validates the handoff before any of it reaches cosign, and writes the tags
with a random heredoc delimiter so no tags line can end the value early.

Each test builds a synthetic handoff directory and a GITHUB_OUTPUT file in a
temporary directory, then parses GITHUB_OUTPUT the way the Actions runner
does (key=value, or key<<DELIM ... DELIM).

Run: python3 -m unittest discover -s tests/scripts -v
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "read-signing-handoff.sh"

REGISTRY = "ghcr.io"
REPOSITORY = "example-org/example-repo"
IMAGE_NAME = "python-3.14-base"
PREFIX = "%s/%s/%s:" % (REGISTRY, REPOSITORY, IMAGE_NAME)
DIGEST = "sha256:" + "ab12" * 16
TAGS = PREFIX + "3.14.1\n" + PREFIX + "latest\n"


def parse_github_output(text: str) -> dict:
    """Parse a GITHUB_OUTPUT file the way the Actions runner does."""
    out = {}
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line:
            continue
        if "<<" in line and ("=" not in line or line.index("<<") < line.index("=")):
            key, delim = line.split("<<", 1)
            body = []
            while i < len(lines) and lines[i] != delim:
                body.append(lines[i])
                i += 1
            if i >= len(lines):
                raise AssertionError("unterminated heredoc for %s" % key)
            i += 1
            out[key] = "\n".join(body)
        else:
            key, value = line.split("=", 1)
            out[key] = value
    return out


class ReadSigningHandoffTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)
        self.handoff = self.tmp / "signing-handoff"
        self.handoff.mkdir()
        self.output = self.tmp / "github_output"
        self.output.write_text("")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_reader(self, digest: str, tags: str, image_exists: str):
        # Written the way publish_image writes them: printf '%s\n'.
        (self.handoff / "digest").write_text(digest + "\n")
        (self.handoff / "tags").write_text(tags if tags.endswith("\n") else tags + "\n")
        (self.handoff / "image-exists").write_text(image_exists + "\n")
        env = dict(os.environ)
        env.update(
            REGISTRY=REGISTRY,
            REPOSITORY=REPOSITORY,
            IMAGE_NAME=IMAGE_NAME,
            GITHUB_OUTPUT=str(self.output),
        )
        return subprocess.run(
            ["bash", str(SCRIPT), str(self.handoff)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def assert_fails(self, result) -> None:
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("::error::", result.stderr)
        self.assertEqual(self.output.read_text(), "", "no outputs on failure")

    def test_valid_handoff_passes_and_writes_outputs(self) -> None:
        result = self.run_reader(DIGEST, TAGS, "false")
        self.assertEqual(result.returncode, 0, result.stderr)
        out = parse_github_output(self.output.read_text())
        self.assertEqual(out["image_exists"], "false")
        self.assertEqual(out["digest"], DIGEST)
        self.assertEqual(out["tags"], TAGS.rstrip("\n"))

    def test_empty_digest_with_image_missing_fails(self) -> None:
        self.assert_fails(self.run_reader("", TAGS, "false"))

    def test_empty_digest_with_image_present_passes(self) -> None:
        result = self.run_reader("", "", "true")
        self.assertEqual(result.returncode, 0, result.stderr)
        out = parse_github_output(self.output.read_text())
        self.assertEqual(out["image_exists"], "true")
        self.assertEqual(out["digest"], "")
        self.assertEqual(out["tags"], "")

    def test_image_exists_yes_fails(self) -> None:
        self.assert_fails(self.run_reader(DIGEST, TAGS, "yes"))

    def test_image_exists_empty_fails(self) -> None:
        self.assert_fails(self.run_reader(DIGEST, TAGS, ""))

    def test_bad_digest_format_fails(self) -> None:
        self.assert_fails(self.run_reader("sha256:XYZ", TAGS, "false"))

    def test_multiline_digest_fails_even_when_image_present(self) -> None:
        self.assert_fails(self.run_reader(DIGEST + "\nimage_exists=false", "", "true"))

    def test_empty_tags_with_image_missing_fails(self) -> None:
        self.assert_fails(self.run_reader(DIGEST, "", "false"))

    def test_foreign_repo_tag_fails(self) -> None:
        foreign = TAGS + "ghcr.io/other-org/other-repo/%s:latest\n" % IMAGE_NAME
        self.assert_fails(self.run_reader(DIGEST, foreign, "false"))

    # The consumers word-split TAGS (`for tag in ${TAGS}`), so a tags line must be
    # exactly one Docker tag: a space would carry a second, foreign tag past the
    # prefix check, and a glob character could expand against the checkout.
    def test_tag_line_with_embedded_space_fails(self) -> None:
        smuggled = TAGS + PREFIX + "v1 ghcr.io/evil/other:latest\n"
        self.assert_fails(self.run_reader(DIGEST, smuggled, "false"))

    def test_tag_line_with_tab_fails(self) -> None:
        self.assert_fails(self.run_reader(DIGEST, TAGS + PREFIX + "v1\tx\n", "false"))

    def test_glob_tag_fails(self) -> None:
        for bad in ("*", "v1?", "[ab]"):
            with self.subTest(tag=bad):
                self.output.write_text("")
                self.assert_fails(self.run_reader(DIGEST, TAGS + PREFIX + bad, "false"))

    def test_tag_with_carriage_return_fails(self) -> None:
        self.assert_fails(self.run_reader(DIGEST, TAGS + PREFIX + "latest\r\n", "false"))

    def test_tag_with_second_colon_or_digest_fails(self) -> None:
        for bad in ("v1:extra", "v1@" + DIGEST):
            with self.subTest(tag=bad):
                self.output.write_text("")
                self.assert_fails(self.run_reader(DIGEST, TAGS + PREFIX + bad, "false"))

    def test_tag_leading_dot_or_dash_fails(self) -> None:
        for bad in (".hidden", "-flag"):
            with self.subTest(tag=bad):
                self.output.write_text("")
                self.assert_fails(self.run_reader(DIGEST, TAGS + PREFIX + bad, "false"))

    def test_tag_length_boundary(self) -> None:
        # Docker allows at most 128 characters in a tag.
        ok = PREFIX + "a" * 128
        result = self.run_reader(DIGEST, ok, "false")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.output.write_text("")
        self.assert_fails(self.run_reader(DIGEST, PREFIX + "a" * 129, "false"))

    def test_prefix_with_empty_tag_fails(self) -> None:
        self.assert_fails(self.run_reader(DIGEST, TAGS + PREFIX, "false"))

    def test_output_delimiter_is_random_per_run(self) -> None:
        delimiters = []
        for _ in range(2):
            self.output.write_text("")
            result = self.run_reader(DIGEST, TAGS, "false")
            self.assertEqual(result.returncode, 0, result.stderr)
            m = re.search(r"^tags<<(SIGNING_HANDOFF_[0-9a-f]{32})$", self.output.read_text(), re.M)
            self.assertIsNotNone(m)
            delimiters.append(m.group(1))
        self.assertNotEqual(delimiters[0], delimiters[1])

    def test_tag_grammar_characters_pass(self) -> None:
        tags = PREFIX + "3.14.1_rc-1\n" + PREFIX + "_x\n" + PREFIX + "V1\n"
        result = self.run_reader(DIGEST, tags, "false")
        self.assertEqual(result.returncode, 0, result.stderr)
        out = parse_github_output(self.output.read_text())
        self.assertEqual(out["tags"], tags.rstrip("\n"))

    def test_tags_line_equal_to_eof_round_trips(self) -> None:
        tags = PREFIX + "1.0\nEOF\nSIGNING_HANDOFF_EOF\n" + PREFIX + "latest"
        result = self.run_reader(DIGEST, tags, "true")
        self.assertEqual(result.returncode, 0, result.stderr)
        out = parse_github_output(self.output.read_text())
        self.assertEqual(out["tags"], tags)
        self.assertEqual(out["digest"], DIGEST)

    def test_missing_env_is_usage_error(self) -> None:
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_OUTPUT"}
        env.update(REGISTRY=REGISTRY, REPOSITORY=REPOSITORY, IMAGE_NAME=IMAGE_NAME)
        result = subprocess.run(
            ["bash", str(SCRIPT), str(self.handoff)],
            capture_output=True, text=True, env=env, check=False,
        )
        self.assertEqual(result.returncode, 2)

    def test_no_argument_is_usage_error(self) -> None:
        result = subprocess.run(
            ["bash", str(SCRIPT)], capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
