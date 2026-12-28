"""Tests for scripts/check-cosign-pins.sh.

The publish workflow installs cosign in two jobs. Both "Install cosign" steps
must carry the same literal cosign-release pin (so Renovate bumps them
together) and the same sigstore/cosign-installer commit SHA. The script is
the drift check. These tests run it against the real workflow file and
against synthetic mutations of that file written to a temporary directory.

The pin and the installer SHA are read from the real file, never hardcoded,
so a Renovate bump does not break the suite.

Run: python3 -m unittest discover -s tests/scripts -v
"""

from __future__ import annotations

import pathlib
import re
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "check-cosign-pins.sh"
WORKFLOW = REPO / ".github" / "workflows" / "publish-base-images.yml"

PIN_LINE = re.compile(r"^([ \t]+cosign-release:)[ \t]*(\S+)[ \t]*$", re.MULTILINE)
INSTALLER = re.compile(r"(sigstore/cosign-installer@)([0-9a-f]{40})")


def run_script(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", str(SCRIPT), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def replace_nth(pattern: re.Pattern, text: str, n: int, repl) -> str:
    """Replace only the n-th (0-based) match of pattern in text."""
    matches = list(pattern.finditer(text))
    if len(matches) <= n:
        raise AssertionError("fixture has fewer than %d matches" % (n + 1))
    m = matches[n]
    return text[: m.start()] + repl(m) + text[m.end() :]


class CheckCosignPinsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.text = WORKFLOW.read_text()
        pins = [m.group(2) for m in PIN_LINE.finditer(self.text)]
        self.assertEqual(len(pins), 2, "real workflow should carry two pins")
        self.pin = pins[0]
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = pathlib.Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def write(self, text: str) -> str:
        path = self.tmp / "workflow.yml"
        path.write_text(text)
        return str(path)

    def assert_fails(self, text: str) -> None:
        result = run_script(self.write(text))
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("::error::", result.stderr)
        self.assertEqual(result.stdout, "")

    def set_pin(self, n: int, value: str, text: str | None = None) -> str:
        return replace_nth(
            PIN_LINE, text if text is not None else self.text, n,
            lambda m: m.group(1) + " " + value,
        )

    def set_both(self, value: str) -> str:
        # One pass over the original text: once a value holds spaces the
        # PIN_LINE pattern no longer matches it, so sequential edits would miss.
        return PIN_LINE.sub(lambda m: m.group(1) + " " + value, self.text)

    def test_real_workflow_passes_and_prints_pin(self) -> None:
        result = run_script(str(WORKFLOW))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.pin + "\n")
        self.assertRegex(self.pin, r"^v[0-9]+\.[0-9]+\.[0-9]+$")

    def test_second_pin_quoted_fails(self) -> None:
        self.assert_fails(self.set_pin(1, '"%s"' % self.pin))

    def test_both_pins_quoted_fail(self) -> None:
        self.assert_fails(self.set_both('"%s"' % self.pin))

    def test_trailing_comment_fails(self) -> None:
        self.assert_fails(self.set_both(self.pin + " # pinned"))

    def test_pre_release_fails(self) -> None:
        self.assert_fails(self.set_both("v9.9.9-rc.1"))

    def test_missing_v_fails(self) -> None:
        self.assert_fails(self.set_both(self.pin.lstrip("v")))

    def test_expression_value_fails(self) -> None:
        self.assert_fails(self.set_both("${{ env.COSIGN_VERSION }}"))

    def test_second_pin_deleted_fails(self) -> None:
        self.assert_fails(replace_nth(PIN_LINE, self.text, 1, lambda m: ""))

    def test_third_pin_added_fails(self) -> None:
        self.assert_fails(
            replace_nth(PIN_LINE, self.text, 0, lambda m: m.group(0) + "\n" + m.group(0))
        )

    def test_differing_values_fail(self) -> None:
        self.assert_fails(self.set_pin(1, "v0.0.1"))

    def test_differing_installer_sha_fails(self) -> None:
        self.assert_fails(
            replace_nth(INSTALLER, self.text, 1, lambda m: m.group(1) + "0" * 40)
        )

    def test_third_installer_ref_fails(self) -> None:
        # A third cosign install (same SHA, no pin of its own) must not slip in.
        line = re.search(r"^.*sigstore/cosign-installer@.*$", self.text, re.M).group(0)
        self.assert_fails(self.text.replace(line, line + "\n" + line, 1))

    def test_third_installer_with_quoted_uses_and_key_fails(self) -> None:
        sha = INSTALLER.search(self.text).group(2)
        extra = (
            "      - name: Install cosign again\n"
            "        \"uses\": \"sigstore/cosign-installer@%s\"\n"
            "        with:\n"
            "          \"cosign-release\": %s\n" % (sha, self.pin)
        )
        self.assert_fails(self.text + extra)

    def test_third_installer_with_mixed_case_owner_fails(self) -> None:
        sha = INSTALLER.search(self.text).group(2)
        self.assert_fails(self.text + "      - uses: Sigstore/Cosign-Installer@%s\n" % sha)

    def test_third_pin_with_mixed_case_key_fails(self) -> None:
        # A step of its own: a line merely indented under the last step's
        # one-line run: would continue that command, not be a key.
        extra = "      - name: extra\n        with:\n          Cosign-Release: %s\n" % self.pin
        self.assert_fails(self.text + extra)

    # Final review DV-2: a third install in any YAML shape counts, not only in
    # block style. Each shape below is valid YAML that actionlint accepts.
    def test_third_installer_as_a_flow_mapping_fails(self) -> None:
        sha = INSTALLER.search(self.text).group(2)
        extra = ("      - { name: again, uses: sigstore/cosign-installer@%s,"
                 " with: { cosign-release: v2.4.0 } }\n" % sha)
        self.assert_fails(self.text + extra)

    def test_third_installer_as_a_folded_scalar_fails(self) -> None:
        sha = INSTALLER.search(self.text).group(2)
        extra = ("      - name: again\n        uses: >-\n"
                 "          sigstore/cosign-installer@%s\n" % sha)
        self.assert_fails(self.text + extra)

    def test_third_installer_behind_a_yaml_tag_fails(self) -> None:
        sha = INSTALLER.search(self.text).group(2)
        self.assert_fails(self.text + "      - uses: !!str sigstore/cosign-installer@%s\n" % sha)

    def test_installer_text_in_a_run_block_or_comment_is_not_counted(self) -> None:
        sha = INSTALLER.search(self.text).group(2)
        extra = (
            "      # sigstore/cosign-installer@%s and cosign-release: v1.2.3 in a comment\n"
            "      - name: mention\n        run: |\n"
            "          echo sigstore/cosign-installer@%s\n"
            "          echo cosign-release: v1.2.3\n" % (sha, sha)
        )
        result = run_script(self.write(self.text + extra))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, self.pin + "\n")

    # Final review DV-1: keys match in any letter case, values do not.
    def test_uppercase_installer_sha_fails(self) -> None:
        # Both refs, so the "two refs differ" rule cannot be what fails it:
        # only the lowercase-hex rule can.
        self.assert_fails(INSTALLER.sub(lambda m: m.group(1) + m.group(2).upper(), self.text))

    def test_uppercase_v_in_both_pins_fails(self) -> None:
        self.assert_fails(self.set_both("V" + self.pin[1:]))

    def test_second_installer_ref_removed_fails(self) -> None:
        self.assert_fails(replace_nth(INSTALLER, self.text, 1, lambda m: "sigstore/other@" + m.group(2)))

    def test_non_sha_installer_ref_fails(self) -> None:
        self.assert_fails(
            self.text.replace(
                INSTALLER.search(self.text).group(0), "sigstore/cosign-installer@v4"
            )
        )

    def test_pattern_inside_run_block_is_not_a_pin(self) -> None:
        # A line where cosign-release: is not the first token (a sed pattern
        # in a run: block) must not count as a third pin.
        extra = "          x=\"$(sed -n 's/cosign-release: v1.2.3/x/p' f)\"\n"
        self.assertEqual(run_script(self.write(self.text + extra)).returncode, 0)

    def test_no_argument_is_usage_error(self) -> None:
        result = run_script()
        self.assertEqual(result.returncode, 2)

    def test_missing_file_is_usage_error(self) -> None:
        result = run_script(str(self.tmp / "nope.yml"))
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
