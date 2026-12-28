"""Behaviour tests for the PR cosign smoke step in publish-base-images.yml.

The step "Smoke-test pinned cosign (sign and verify a blob)" runs on pull
requests only. It signs a blob with an ephemeral key and no transparency log,
verifies it, and requires a tampered copy to fail. These tests lift the step's
run: block out of the workflow and execute it against a fake cosign placed
first on PATH, so the shell logic itself is exercised, not just its text.

The fake reproduces what cosign v3.1.7 was measured to print (2026-12-28,
checksum- and signature-verified darwin-arm64 release binary, stdout and
stderr captured separately): every line of generate-key-pair, sign-blob and
verify-blob output goes to stderr, including "Verified OK", and stdout stays
empty; paths are printed exactly as passed (a symlinked path is not
resolved); verify-blob with --rekor-threshold=0 prints one fixed
"WARNING: Skipping tlog verification ..." line; the deprecated
--insecure-ignore-tlog and --private-infrastructure flags each add a
"Flag ... has been deprecated" line; with no tlog-skip flag the bundle fails
with "0 < 1" log entries; a tampered blob prints the WARNING, then
"Error: failed to verify signature: ..." and "error during command
execution: failed to verify signature: ..." with the same reason, and exits 1.

What is pinned:
  - the step uses --rekor-threshold=0 and no deprecated tlog flag, so a clean
    run prints no deprecation line;
  - any cosign stderr line outside the exact measured set for that command (a
    new deprecation, a new warning, changed text, text after an allowed
    line) fails the step, for generate-key-pair, sign-blob, verify-blob and
    the tampered verify-blob alike, and any stdout output fails it too;
  - the lines are compared as bytes: a NUL in an unexpected line still fails
    under GNU grep (the runner's grep), and a grep error fails the step
    instead of reading as "nothing unexpected";
  - a non-zero cosign exit fails the step even when every line is allowed;
  - verify must print "Verified OK", a tampered blob must be rejected, and it
    must be rejected because the signature does not match, not for an
    unrelated error that would make the check pass without testing anything;
    the tampered call's output is always shown;
  - the installed cosign must report the pinned version.

Tests that need GNU grep use the system grep when it is GNU (the runner) and
otherwise put ggrep first on PATH as grep (macOS with Homebrew grep); when
neither exists they FAIL rather than skip.

PUBLISH_WORKFLOW_FILE, when set, points the tests at another copy of the
workflow (for example an older revision, to show the tests fail there).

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
WORKFLOW = pathlib.Path(
    os.environ.get("PUBLISH_WORKFLOW_FILE")
    or REPO / ".github" / "workflows" / "publish-base-images.yml"
)
STEP_NAME = "- name: Smoke-test pinned cosign"

# The one WARNING cosign v3.1.7 prints for a verify that skips the log.
TLOG_WARNING = (
    "WARNING: Skipping tlog verification is an insecure practice that lacks "
    "transparency and auditability verification for the blob."
)

FAKE_COSIGN = r"""#!/usr/bin/env bash
# Fake cosign for test_cosign_smoke_step.py: prints what v3.1.7 was measured
# to print, all on stderr. Knobs (environment):
#   FAKE_VERSION            GitVersion reported by "cosign version"
#   FAKE_EXTRA_KEYGEN / FAKE_EXTRA_SIGN / FAKE_EXTRA_VERIFY
#                           one extra stderr line for that subcommand
#   FAKE_ACCEPT_TAMPERED=1  verify-blob succeeds even for a changed blob
#   FAKE_TAMPER_REASON      error text when the blob does not match
#   FAKE_TAMPER_SILENT=1    a changed blob exits 1 with no error line
#   FAKE_EXTRA_TAMPERED     one extra stderr line, only when the blob does
#                           not match (the tampered call)
#   FAKE_STDOUT_CMD + FAKE_STDOUT_LINE
#                           print that line on STDOUT for that subcommand
#   FAKE_STDOUT_TAMPERED    print this line on STDOUT, only in the tampered call
#   FAKE_STDOUT_RAW_CMD + FAKE_STDOUT_RAW
#                           print that text on STDOUT with no trailing newline
#   FAKE_NUL_VERIFY=1       verify-blob prints an unexpected stderr line that
#                           holds a NUL byte
#   FAKE_EXIT_SIGN          sign-blob prints only its usual lines, then exits
#                           with this code
#   FAKE_KEYGEN_SUFFIX / FAKE_SIGN_SUFFIX
#                           text appended to the real "Private key written
#                           to <path>" / "Using payload from: <path>" line
set -u
cmd="$1"; shift
if [ "${FAKE_STDOUT_CMD:-}" = "${cmd}" ]; then echo "${FAKE_STDOUT_LINE}"; fi
if [ "${FAKE_STDOUT_RAW_CMD:-}" = "${cmd}" ]; then printf '%s' "${FAKE_STDOUT_RAW}"; fi
arg_after() {
  local flag="$1"; shift
  while [ $# -gt 0 ]; do
    if [ "$1" = "$flag" ]; then echo "$2"; return 0; fi
    case "$1" in "$flag"=*) echo "${1#*=}"; return 0 ;; esac
    shift
  done
}
last_arg() { local a=""; for a in "$@"; do :; done; echo "$a"; }
skips_tlog=0
for a in "$@"; do
  case "$a" in
    --insecure-ignore-tlog|--insecure-ignore-tlog=true)
      echo "Flag --insecure-ignore-tlog has been deprecated, replace --insecure-ignore-tlog=true with --rekor-threshold=0, or remove --insecure-ignore-tlog=false" >&2
      skips_tlog=1 ;;
    --private-infrastructure|--private-infrastructure=true)
      echo "Flag --private-infrastructure has been deprecated, replace --private-infrastructure=true with --rekor-threshold=0, or remove --private-infrastructure=false" >&2
      skips_tlog=1 ;;
    --rekor-threshold=0) skips_tlog=1 ;;
  esac
done
case "$cmd" in
  version)
    printf 'GitVersion:    %s\n' "${FAKE_VERSION:-v0.0.0}" ;;
  generate-key-pair)
    prefix="$(arg_after --output-key-prefix "$@")"
    : > "${prefix}.key"; : > "${prefix}.pub"
    echo "Private key written to ${prefix}.key${FAKE_KEYGEN_SUFFIX:-}" >&2
    echo "Public key written to ${prefix}.pub" >&2
    if [ -n "${FAKE_EXTRA_KEYGEN:-}" ]; then echo "${FAKE_EXTRA_KEYGEN}" >&2; fi ;;
  sign-blob)
    blob="$(last_arg "$@")"; bundle="$(arg_after --bundle "$@")"
    echo "Using payload from: ${blob}${FAKE_SIGN_SUFFIX:-}" >&2
    echo "Signing artifact..." >&2
    cp "${blob}" "${bundle}"
    echo "Wrote bundle to file ${bundle}" >&2
    if [ -n "${FAKE_EXTRA_SIGN:-}" ]; then echo "${FAKE_EXTRA_SIGN}" >&2; fi
    if [ -n "${FAKE_EXIT_SIGN:-}" ]; then exit "${FAKE_EXIT_SIGN}"; fi ;;
  verify-blob)
    blob="$(last_arg "$@")"; bundle="$(arg_after --bundle "$@")"
    if [ -n "${FAKE_EXTRA_VERIFY:-}" ]; then echo "${FAKE_EXTRA_VERIFY}" >&2; fi
    if [ "${FAKE_NUL_VERIFY:-}" = 1 ]; then
      printf 'Flag --x has been deprecated, injected\000 after a NUL\n' >&2
    fi
    if [ "$skips_tlog" != 1 ]; then
      echo "Error: failed to verify log inclusion: not enough verified log entries from transparency log: 0 < 1" >&2
      exit 1
    fi
    echo "WARNING: Skipping tlog verification is an insecure practice that lacks transparency and auditability verification for the blob." >&2
    if cmp -s "${blob}" "${bundle}" || [ "${FAKE_ACCEPT_TAMPERED:-}" = 1 ]; then
      if [ "${FAKE_NO_VERIFIED_OK:-}" != 1 ]; then echo "Verified OK" >&2; fi
      exit 0
    fi
    if [ -n "${FAKE_STDOUT_TAMPERED:-}" ]; then echo "${FAKE_STDOUT_TAMPERED}"; fi
    if [ -n "${FAKE_EXTRA_TAMPERED:-}" ]; then echo "${FAKE_EXTRA_TAMPERED}" >&2; fi
    if [ "${FAKE_TAMPER_SILENT:-}" = 1 ]; then exit 1; fi
    reason="${FAKE_TAMPER_REASON:-failed to verify signature: could not verify message: invalid signature when validating ASN.1 encoded signature}"
    echo "Error: ${reason}" >&2
    echo "error during command execution: ${reason}" >&2
    exit 1 ;;
  *)
    echo "fake cosign: unexpected subcommand ${cmd}" >&2
    exit 2 ;;
esac
"""


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def smoke_run_block(text: str) -> str:
    """Return the smoke step's run: | block, dedented, blank lines kept."""
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip().startswith(STEP_NAME))
    key_indent = indent_of(lines[start]) + 2
    run_at = None
    for i in range(start + 1, len(lines)):
        line = lines[i]
        if line.strip() and indent_of(line) < key_indent:
            break
        if indent_of(line) == key_indent and line.strip() == "run: |":
            run_at = i
            break
    if run_at is None:
        raise AssertionError("smoke step has no 'run: |' block")
    body = []
    for line in lines[run_at + 1:]:
        if line.strip() and indent_of(line) <= key_indent:
            break
        body.append(line)
    while body and not body[-1].strip():
        body.pop()
    block_indent = min(indent_of(l) for l in body if l.strip())
    return "\n".join(l[block_indent:] for l in body) + "\n"


class CosignSmokeStepTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.script = smoke_run_block(WORKFLOW.read_text(encoding="utf-8"))
        cls.pin = subprocess.run(
            ["bash", str(REPO / "scripts" / "check-cosign-pins.sh"),
             ".github/workflows/publish-base-images.yml"],
            cwd=REPO, capture_output=True, text=True, check=True,
        ).stdout.strip()

    def gnu_grep_dir(self, tmp: str) -> str | None:
        """None when `grep` is already GNU grep; else a dir holding ggrep as grep.

        Fails (never skips) when no GNU grep exists: the runner's grep is GNU,
        so a guard that only holds under BSD grep must not pass unnoticed.
        """
        first = subprocess.run(["grep", "--version"], capture_output=True, text=True)
        if "GNU grep" in first.stdout:
            return None
        ggrep = shutil.which("ggrep")
        if ggrep is None:
            self.fail("GNU grep is required (the runner's grep); install it as ggrep")
        gnu = pathlib.Path(tmp) / "gnu"
        gnu.mkdir()
        (gnu / "grep").symlink_to(ggrep)
        return str(gnu)

    def run_step(
        self, gnu_grep: bool = False, stub_grep: str = "", **knobs: str
    ) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory() as tmp:
            fakebin = pathlib.Path(tmp) / "bin"
            fakebin.mkdir()
            fake = fakebin / "cosign"
            fake.write_text(FAKE_COSIGN, encoding="utf-8")
            fake.chmod(0o755)
            runner_temp = pathlib.Path(tmp) / "runner-temp"
            runner_temp.mkdir()
            path = [str(fakebin), os.environ.get("PATH", "")]
            if gnu_grep:
                gnu = self.gnu_grep_dir(tmp)
                if gnu:
                    path.insert(0, gnu)
            if stub_grep:
                stub = pathlib.Path(tmp) / "stub"
                stub.mkdir()
                (stub / "grep").write_text(stub_grep, encoding="utf-8")
                (stub / "grep").chmod(0o755)
                path.insert(0, str(stub))
            env = {
                "PATH": os.pathsep.join(path),
                "HOME": os.environ.get("HOME", tmp),
                "RUNNER_TEMP": str(runner_temp),
                "IMAGE_NAME": "nodejs-26-base-linux-amd64",
                "GITHUB_SHA": "0" * 40,
                "FAKE_VERSION": self.pin,
                # A UTF-8 locale, as on the runner: under it GNU grep treats
                # a NUL or invalid byte as binary data. C.UTF-8 is built into
                # glibc and macOS, so no generated locale is needed (a missing
                # one would make bash print a setlocale warning on stderr).
                "LC_ALL": "C.UTF-8",
            }
            env.update(knobs)
            return subprocess.run(
                ["bash", "-c", self.script], cwd=REPO, env=env,
                capture_output=True, text=True, errors="replace", timeout=60,
            )

    def assert_fails(self, proc: subprocess.CompletedProcess, needle: str) -> None:
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertIn("::error::", out)
        self.assertIn(needle, out)
        self.assertNotIn("OK: pinned cosign signs, verifies", out)

    def test_block_has_no_unexpanded_expression(self) -> None:
        self.assertNotIn("${{", self.script)

    def test_clean_run_passes(self) -> None:
        proc = self.run_step()
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertIn("OK: pinned cosign signs, verifies, and rejects a tampered blob", out)

    def test_step_uses_no_deprecated_tlog_flag(self) -> None:
        # Shell comments may name the deprecated flags to explain the choice;
        # only command lines must not use them.
        code = "\n".join(
            l for l in self.script.splitlines() if not l.lstrip().startswith("#")
        )
        self.assertIn("--rekor-threshold=0", code)
        self.assertNotIn("--insecure-ignore-tlog", code)
        self.assertNotIn("--private-infrastructure", code)
        proc = self.run_step()
        self.assertNotIn("deprecated", (proc.stdout + proc.stderr).lower())

    def test_the_tlog_warning_is_shown_not_hidden(self) -> None:
        # The one allowed WARNING stays visible in the log; the guard checks
        # it, it does not swallow it.
        proc = self.run_step()
        self.assertIn(TLOG_WARNING, proc.stdout + proc.stderr)

    def test_unexpected_verify_output_fails(self) -> None:
        line = "Flag --some-flag has been deprecated, use --other"
        self.assert_fails(self.run_step(FAKE_EXTRA_VERIFY=line), line)

    def test_unexpected_sign_output_fails(self) -> None:
        line = "WARNING: a new notice from sign-blob"
        self.assert_fails(self.run_step(FAKE_EXTRA_SIGN=line), line)

    def test_unexpected_keygen_output_fails(self) -> None:
        line = "Flag --output-key-prefix has been deprecated"
        self.assert_fails(self.run_step(FAKE_EXTRA_KEYGEN=line), line)

    def test_verify_without_verified_ok_fails(self) -> None:
        self.assert_fails(self.run_step(FAKE_NO_VERIFIED_OK="1"), "Verified OK")

    def test_accepted_tampered_blob_fails(self) -> None:
        self.assert_fails(self.run_step(FAKE_ACCEPT_TAMPERED="1"), "cosign verified a tampered blob")

    def test_tampered_blob_rejected_for_another_reason_fails(self) -> None:
        proc = self.run_step(FAKE_TAMPER_REASON="open bundle: no such file or directory")
        self.assert_fails(proc, "unexpected reason")

    def test_version_mismatch_fails(self) -> None:
        self.assert_fails(self.run_step(FAKE_VERSION="v9.9.9"), "does not match the pin")

    def test_clean_run_passes_with_gnu_grep(self) -> None:
        proc = self.run_step(gnu_grep=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    # -- the guard compares bytes and fails on its own errors --------------

    def test_nul_byte_in_an_unexpected_line_fails_with_gnu_grep(self) -> None:
        # Under a UTF-8 locale GNU grep calls a file holding a NUL "binary",
        # prints "binary file matches" instead of the line, and an empty
        # capture read as "nothing unexpected".
        # The exit code alone already fails it (GNU grep exits 0 on "binary
        # file matches"); comparing bytes (-a, LC_ALL=C) also puts the
        # offending line in the annotation instead of an empty one.
        proc = self.run_step(gnu_grep=True, FAKE_NUL_VERIFY="1")
        self.assert_fails(
            proc,
            "::error::unexpected cosign verify-blob output: Flag --x has been deprecated, injected",
        )

    def test_grep_failure_inside_the_guard_fails_the_step(self) -> None:
        # A grep that errors (rc 2) must fail the step, not read as clean.
        real = shutil.which("grep")
        stub = (
            "#!/usr/bin/env bash\n"
            'for a in "$@"; do\n'
            '  if [ "$a" = "-v" ]; then echo "grep: stub failure" >&2; exit 2; fi\n'
            "done\n"
            'exec "%s" "$@"\n' % real
        )
        self.assert_fails(self.run_step(stub_grep=stub), "grep failed")

    def test_nonzero_exit_with_only_allowed_output_fails(self) -> None:
        self.assert_fails(self.run_step(FAKE_EXIT_SIGN="1"), "cosign sign-blob exited 1")

    # -- whole lines, exact text --------------------------------------------

    # The real allowed line (with its real path) plus trailing text: only a
    # whole-line match (-x) rejects it.

    def test_text_after_an_allowed_keygen_line_fails(self) -> None:
        suffix = ". Flag --output-key-prefix has been deprecated"
        proc = self.run_step(FAKE_KEYGEN_SUFFIX=suffix)
        self.assert_fails(proc, "unexpected cosign generate-key-pair output: Private key written to ")
        self.assertIn(".key" + suffix, proc.stdout)

    def test_text_after_an_allowed_sign_line_fails(self) -> None:
        suffix = ". WARNING: a new notice, injected"
        proc = self.run_step(FAKE_SIGN_SUFFIX=suffix)
        self.assert_fails(proc, "unexpected cosign sign-blob output: Using payload from: ")
        self.assertIn("cosign-smoke.txt" + suffix, proc.stdout)

    def test_unrelated_line_that_starts_like_an_allowed_one_fails(self) -> None:
        # A line whose prefix looks allowed but names another path.
        line = "Private key written to /dev/null. Flag --output-key-prefix has been deprecated"
        self.assert_fails(self.run_step(FAKE_EXTRA_KEYGEN=line), "unexpected cosign generate-key-pair output")

    def test_allowed_lines_are_fixed_strings_not_patterns(self) -> None:
        # "Signing artifact..." read as a pattern would let any three
        # characters through; it must match only literally.
        line = "Signing artifact!!!"
        self.assert_fails(
            self.run_step(FAKE_EXTRA_SIGN=line),
            "unexpected cosign sign-blob output: " + line,
        )

    # FAKE_EXTRA_VERIFY reaches both verify calls; the needle names the
    # first (good-blob) call, so the tampered call's own list cannot be what
    # catches the line.

    def test_new_warning_on_verify_fails(self) -> None:
        line = "WARNING: something new"
        self.assert_fails(
            self.run_step(FAKE_EXTRA_VERIFY=line),
            "unexpected cosign verify-blob output: " + line,
        )

    def test_line_that_only_contains_verified_ok_fails(self) -> None:
        line = "note: Verified OK is deprecated"
        self.assert_fails(
            self.run_step(FAKE_EXTRA_VERIFY=line),
            "unexpected cosign verify-blob output: " + line,
        )

    # -- stdout ---------------------------------------------------------------

    def test_any_stdout_output_fails(self) -> None:
        line = "WARNING: a notice printed on stdout, injected"
        for cmd in ("generate-key-pair", "sign-blob", "verify-blob"):
            with self.subTest(cmd=cmd):
                proc = self.run_step(FAKE_STDOUT_CMD=cmd, FAKE_STDOUT_LINE=line)
                self.assert_fails(proc, "cosign %s printed to stdout" % cmd)
                self.assertIn(line, proc.stdout + proc.stderr)

    def test_stdout_without_a_newline_still_yields_an_annotation(self) -> None:
        # The runner only reads a workflow command at the start of a line, so
        # the ::error:: must not be glued to stdout text that has no newline.
        proc = self.run_step(FAKE_STDOUT_RAW_CMD="sign-blob", FAKE_STDOUT_RAW="partial")
        self.assert_fails(proc, "printed to stdout")
        self.assertIn(
            "::error::cosign sign-blob printed to stdout",
            [l[: len("::error::cosign sign-blob printed to stdout")] for l in proc.stdout.splitlines()],
        )

    def test_stdout_output_in_the_tampered_call_fails(self) -> None:
        line = "WARNING: a notice printed on stdout by the tampered call"
        proc = self.run_step(FAKE_STDOUT_TAMPERED=line)
        self.assert_fails(proc, "cosign verify-blob printed to stdout")
        self.assertIn(line, proc.stdout + proc.stderr)

    # -- the tampered call ----------------------------------------------------

    def test_extra_line_in_the_tampered_call_is_shown_and_fails(self) -> None:
        line = "Flag --y has been deprecated, injected in the tampered call"
        proc = self.run_step(FAKE_EXTRA_TAMPERED=line)
        self.assert_fails(proc, "unexpected cosign verify-blob (tampered blob) output")
        self.assertIn(line, proc.stdout + proc.stderr)

    def test_unrelated_error_containing_the_reason_text_fails(self) -> None:
        reason = "open bundle: no such file or directory (after a cached failed to verify signature result)"
        self.assert_fails(self.run_step(FAKE_TAMPER_REASON=reason), "unexpected reason")

    def test_tampered_call_with_no_error_line_fails(self) -> None:
        self.assert_fails(self.run_step(FAKE_TAMPER_SILENT="1"), "unexpected reason")


if __name__ == "__main__":
    unittest.main()
