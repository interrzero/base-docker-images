"""Tests for scripts/publish-failure-issue.sh.

The script runs as a job of the very publish run it reports on, so the run is
still in progress when it reads the logs. A stand-in for gh answers the calls
the script makes, and answers the way gh does for an unfinished run: "gh run
view --log-failed" fails with "run <id> is still in progress; logs will be
available when it is complete", while a finished job's own log is served.

The trivy table rows below use "|" where trivy draws box characters; the
script does not depend on either.

Run: python3 -m unittest discover -s tests/scripts -v
"""

from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

SCRIPT = (
    pathlib.Path(__file__).resolve().parents[2] / "scripts" / "publish-failure-issue.sh"
)

GH_STUB = r'''#!/usr/bin/env python3
"""Stand-in for gh: answers the calls publish-failure-issue.sh makes."""
import json, os, pathlib, subprocess, sys

state = pathlib.Path(os.environ["GH_STUB_DIR"])
args = sys.argv[1:]
with open(state / "calls.log", "a") as log:
    log.write(json.dumps(args) + "\n")


def option(name):
    return args[args.index(name) + 1] if name in args else None


if args[:2] == ["run", "view"]:
    sys.stderr.write(
        "run %s is still in progress; logs will be available when it is complete\n"
        % args[2]
    )
    sys.exit(1)
if args[:2] == ["issue", "list"]:
    sys.exit(0)
if args[:2] in (["issue", "create"], ["issue", "edit"]):
    # Scanner text may hold bytes that are not valid UTF-8; keep them as is.
    (state / "title").write_text(option("--title"), errors="surrogateescape")
    (state / "body").write_text(option("--body"), errors="surrogateescape")
    sys.exit(0)
if args[0] == "api":
    path = next(a for a in args[1:] if not a.startswith("-"))
    if path.endswith("/logs"):
        job = path.split("/")[-2]
        log = state / ("job-%s.log" % job)
        # job-<id>.fail holds how many more fetches of that log fail first.
        fail = state / ("job-%s.fail" % job)
        if fail.exists() and int(fail.read_text() or "0") > 0:
            fail.write_text(str(int(fail.read_text()) - 1))
            sys.stderr.write("HTTP 404: Not Found\n")
            sys.exit(1)
        if not log.exists():
            sys.stderr.write("HTTP 404: Not Found\n")
            sys.exit(1)
        sys.stdout.write(log.read_text())
        sys.exit(0)
    if "/jobs" in path:
        jobs = state / "jobs.json"
        if not jobs.exists():
            sys.stderr.write("HTTP 403: Resource not accessible by integration\n")
            sys.exit(1)
        result = subprocess.run(
            ["jq", "-r", option("--jq")],
            input=jobs.read_text(),
            capture_output=True,
            text=True,
            check=True,
        )
        sys.stdout.write(result.stdout)
        sys.exit(0)
sys.stderr.write("unexpected gh call: %r\n" % args)
sys.exit(2)
'''

# Job logs in the shape GitHub serves them: every line timestamped, each step
# opening with "##[group]Run" (an action's inner steps with "##[start-action"),
# run-block source echoed with a [36;1m escape, the runner's own closing
# "Process completed" error, and the post-job steps after "Post job cleanup.".
# CVE-2099-* strings sit in places that did not block the publish: a step that
# passed, the post-job steps, and a job that passed.
EARLIER_STEP = """\
2026-10-21T15:03:40.0000000Z ##[group]Run ./scripts/an-earlier-check.sh
2026-10-21T15:03:40.0100000Z [36;1m./scripts/an-earlier-check.sh[0m
2026-10-21T15:03:40.0200000Z ##[endgroup]
2026-10-21T15:03:40.1000000Z note: CVE-2099-0002 was reviewed and does not apply
"""

POST_JOB = """\
2026-10-21T15:04:53.0000000Z Post job cleanup.
2026-10-21T15:04:53.1000000Z ##[group]Generating build summary
2026-10-21T15:04:53.2000000Z cache note mentioning CVE-2099-0003
2026-10-21T15:04:53.3000000Z Artifact download URL: https://example.invalid/artifacts/1
"""

TRIVY_FAILURE = (
    EARLIER_STEP
    + """\
2026-10-21T15:04:46.0000000Z ##[start-action display=Run Trivy;id=__trivy-action.__run_4]
2026-10-21T15:04:46.0100000Z ##[group]Run entrypoint.sh
2026-10-21T15:04:46.0200000Z [36;1mentrypoint.sh[0m
2026-10-21T15:04:46.0300000Z ##[endgroup]
2026-10-21T15:04:52.8549928Z 2026-10-21T15:04:52Z\tINFO\t[wolfi] Detecting vulnerabilities...
2026-10-21T15:04:52.8607307Z Total: 1 (MEDIUM: 0, HIGH: 1, CRITICAL: 0)
2026-10-21T15:04:52.8610570Z | ca-certificates-bundle | CVE-2026-111943 | HIGH     | fixed  | 20260909-r2 | 20260909-r3 | golang: crypto/x509 |
2026-10-21T15:04:52.8652064Z ##[error]Process completed with exit code 1.
2026-10-21T15:04:52.8657921Z ##[end-action id=__trivy-action.__run_4;outcome=failure;conclusion=failure]
"""
    + POST_JOB
)

GATE_FAILURE = (
    EARLIER_STEP
    + """\
2026-10-21T15:04:03.3721108Z ##[group]Run ./scripts/check-virtualenv-seeds.sh "$IMAGE_REF" "$PLATFORM"
2026-10-21T15:04:03.3721623Z [36;1m./scripts/check-virtualenv-seeds.sh "$IMAGE_REF" "$PLATFORM"[0m
2026-10-21T15:04:03.3779485Z ##[endgroup]
2026-10-21T15:04:08.2668242Z   inventory references:
2026-10-21T15:04:08.2815979Z ##[error]inventory still declares setuptools versions that are not on disk:
2026-10-21T15:04:08.2825416Z       setuptools-84.0.0.dist-info
2026-10-21T15:04:08.2827839Z ##[error]Process completed with exit code 1.
"""
    + POST_JOB
)

# A job that passed is never read, even if its log mentions a CVE.
PASSING_JOB = "2026-10-21T15:01:00.0000000Z echo CVE-2099-0001 is only an example\n"

# What the daily "verify the published :latest" step holds in its own "$log"
# file: trivy's table output for one image, captured before the step fails.
# The step runs inside the job it reports on, so the script cannot read that
# job's log; the caller hands this file over as FINDINGS_FILE instead. The
# same CVE covers busybox-binsh and ssl_client on continuation rows that do
# not repeat the CVE id (issue #589, run 50099998145).
DAILY_SCAN_LOG = """\
2026-12-17T16:25:07Z\tINFO\t[alpine] Detecting vulnerabilities...

ghcr.io/example/base-images/fips-base-linux-arm64:latest (alpine 3.25.0)
========================================================================
Total: 3 (MEDIUM: 3, HIGH: 0, CRITICAL: 0)

| Library       | Vulnerability  | Severity | Status | Installed Version | Fixed Version | Title                                                      |
| busybox       | CVE-2026-38753 | MEDIUM   | fixed  | 1.38.0-r9         | 1.38.0-r10    | busybox: Busybox: Denial of Service via crafted AWK script |
| busybox-binsh |                |          |        |                   |               |                                                            |
| ssl_client    |                |          |        |                   |               |                                                            |
"""

# Scanner output with no finding rows at all.
NO_CVE_SCAN_LOG = """\
2026-12-17T06:12:01Z\tINFO\t[wolfi] Detecting vulnerabilities...
2026-12-17T06:12:02Z\tWARN\tsomething went wrong reading the image config
"""

WORKFLOWS = pathlib.Path(__file__).resolve().parents[2] / ".github" / "workflows"


@unittest.skipUnless(shutil.which("jq") and shutil.which("bash"), "needs jq and bash")
class PublishFailureIssueTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = pathlib.Path(self.tmp.name)
        bin_dir = self.state / "bin"
        bin_dir.mkdir()
        stub = bin_dir / "gh"
        stub.write_text(GH_STUB)
        stub.chmod(0o755)
        self.env = {
            key: value
            for key, value in os.environ.items()
            if key
            not in (
                "TAG_SHA",
                "MAIN_REF",
                "GITHUB_REPOSITORY",
                "GH_TOKEN",
                "FINDINGS_FILE",
            )
        }
        self.env.update(
            PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
            GH_REPO="example/base-images",
            GH_STUB_DIR=str(self.state),
            LOG_RETRY_DELAY_SECONDS="0",
        )

    def failed_run(self, failing_log: str) -> None:
        jobs = [
            {"id": 11, "name": "publish_image (linux/amd64)", "conclusion": "failure"},
            {"id": 12, "name": "publish_image (linux/arm64)", "conclusion": "failure"},
            {"id": 13, "name": "generate-matrix", "conclusion": "success"},
        ]
        (self.state / "jobs.json").write_text(json.dumps({"jobs": jobs}))
        (self.state / "job-11.log").write_text(failing_log)
        (self.state / "job-12.log").write_text(failing_log)
        (self.state / "job-13.log").write_text(PASSING_JOB)

    def open_issue(
        self,
        image: str = "nginx-base",
        run_id: str | None = "1001",
        findings_file: str | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> tuple[str, str]:
        args = ["bash", str(SCRIPT), "open", image, "https://example.invalid/run"]
        if run_id is not None:
            args.append(run_id)
        env = dict(self.env)
        if findings_file is not None:
            env["FINDINGS_FILE"] = findings_file
        env.update(extra_env or {})
        result = subprocess.run(
            args,
            env=env,
            capture_output=True,
            text=True,
            errors="surrogateescape",
            timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.stderr = result.stderr
        return (
            (self.state / "title").read_text(errors="surrogateescape"),
            (self.state / "body").read_text(errors="surrogateescape"),
        )

    def findings_file(self, content: str | bytes) -> str:
        path = self.state / "scan.log"
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content)
        return str(path)

    def test_a_cve_failure_is_titled_with_its_findings(self):
        self.failed_run(TRIVY_FAILURE)
        title, body = self.open_issue()
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-111943", body)
        # Only the failed step counts: not a passing job, not a passing step
        # of the failed job, not the post-job steps.
        for elsewhere in ("CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"):
            self.assertNotIn(elsewhere, body)
        calls = (self.state / "calls.log").read_text()
        self.assertNotIn('"view"', calls)
        self.assertIn('"--paginate"', calls)

    def test_a_gate_failure_without_cves_says_which_check_failed(self):
        self.failed_run(GATE_FAILURE)
        title, body = self.open_issue("python-3.14-base")
        self.assertEqual(
            title,
            "python-3.14-base: publish blocked by a failing gate check (no CVE findings)",
        )
        self.assertIn("inventory still declares setuptools versions", body)
        # The detail printed under the error line is carried with it.
        self.assertIn("setuptools-84.0.0.dist-info", body)
        for noise in (
            "Process completed with exit code",
            "Post job cleanup",
            "Artifact download URL",
            "36;1m",
            "CVE-2099",
        ):
            self.assertNotIn(noise, body)

    def test_a_job_log_not_served_at_first_is_retried(self):
        self.failed_run(TRIVY_FAILURE)
        (self.state / "job-11.fail").write_text("1")
        (self.state / "job-12.fail").write_text("2")
        title, body = self.open_issue()
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        calls = (self.state / "calls.log").read_text()
        self.assertEqual(calls.count("/jobs/12/logs"), 3)

    def test_unreadable_logs_still_file_an_issue(self):
        title, body = self.open_issue()
        self.assertEqual(
            title,
            "nginx-base: publish blocked by a failing gate check (no CVE findings)",
        )
        self.assertIn("could not extract the finding table", body)

    def test_an_in_job_caller_hands_over_its_scanner_output(self):
        # Issue #589: the daily verify step has no run id to give and could
        # not read its own job's log if it had one, so before FINDINGS_FILE
        # the issue claimed "no CVE findings" over a MEDIUM CVE.
        title, body = self.open_issue(
            "fips-base", run_id=None, findings_file=self.findings_file(DAILY_SCAN_LOG)
        )
        self.assertEqual(
            title, "fips-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-38753", body)
        self.assertIn("Total: 3 (MEDIUM: 3, HIGH: 0, CRITICAL: 0)", body)
        self.assertNotIn("could not extract the finding table", body)
        # The file is the source; no job log is fetched for it.
        calls = (self.state / "calls.log").read_text()
        self.assertNotIn("/jobs", calls)

    def test_an_empty_findings_file_variable_keeps_the_run_id_path(self):
        self.failed_run(TRIVY_FAILURE)
        title, body = self.open_issue(findings_file="")
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-111943", body)

    def test_a_missing_findings_file_falls_back_with_a_warning(self):
        missing = str(self.state / "no-such-scan.log")
        title, body = self.open_issue(run_id=None, findings_file=missing)
        self.assertEqual(
            title,
            "nginx-base: publish blocked by a failing gate check (no CVE findings)",
        )
        self.assertIn("could not extract the finding table", body)
        self.assertIn("no-such-scan.log", self.stderr)

    def test_a_missing_findings_file_still_uses_the_run_id(self):
        self.failed_run(TRIVY_FAILURE)
        missing = str(self.state / "no-such-scan.log")
        title, body = self.open_issue(findings_file=missing)
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-111943", body)

    def test_a_findings_file_without_finding_rows_says_so_and_shows_its_tail(self):
        # A readable file that yields no finding rows (a killed or truncated
        # scan) must not repeat the #589 wording "no CVE findings". The title
        # keeps the "publish blocked" prefix so the open issue is reused.
        title, body = self.open_issue(
            run_id=None, findings_file=self.findings_file(NO_CVE_SCAN_LOG)
        )
        self.assertEqual(
            title, "nginx-base: publish blocked - scanner output had no finding rows"
        )
        self.assertIn("something went wrong reading the image config", body)
        self.assertIn("no finding rows", self.stderr)

    def test_an_empty_findings_file_says_so_with_an_empty_block(self):
        title, body = self.open_issue(
            run_id=None, findings_file=self.findings_file("")
        )
        self.assertEqual(
            title, "nginx-base: publish blocked - scanner output had no finding rows"
        )
        self.assertEqual(len(fence_lines(body)), 2, body)
        self.assertEqual([line for line in fenced(body) if line.strip()], [])
        self.assertNotIn("could not extract the finding table", body)
        self.assertIn("no finding rows", self.stderr)

    def test_a_findings_file_wins_over_a_run_id(self):
        self.failed_run(TRIVY_FAILURE)
        title, body = self.open_issue(
            "fips-base", findings_file=self.findings_file(DAILY_SCAN_LOG)
        )
        self.assertEqual(
            title, "fips-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-38753", body)
        self.assertNotIn("CVE-2026-111943", body)
        calls = (self.state / "calls.log").read_text()
        self.assertNotIn("/jobs", calls)

    @unittest.skipIf(os.geteuid() == 0, "root can read a mode 000 file")
    def test_an_unreadable_findings_file_falls_back_to_the_run_id(self):
        self.failed_run(TRIVY_FAILURE)
        path = self.findings_file(DAILY_SCAN_LOG)
        os.chmod(path, 0)
        self.addCleanup(os.chmod, path, 0o600)
        title, body = self.open_issue(findings_file=path)
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-111943", body)
        self.assertNotIn("CVE-2026-38753", body)
        self.assertIn("scan.log", self.stderr)

    def test_a_directory_as_findings_file_falls_back_to_the_run_id(self):
        self.failed_run(TRIVY_FAILURE)
        directory = self.state / "scan-dir"
        directory.mkdir()
        title, body = self.open_issue(findings_file=str(directory))
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-111943", body)
        self.assertIn("is not a readable regular file", self.stderr)

    def test_echoed_run_block_source_in_the_failed_step_is_not_a_finding(self):
        self.assertIn("CVE-2099-9999", ECHOED_SOURCE_FAILURE)
        self.failed_run(ECHOED_SOURCE_FAILURE)
        title, body = self.open_issue()
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertNotIn("CVE-2099-9999", body)

    def test_a_findings_file_body_copies_the_table_from_total_in_order(self):
        # Issue #589: busybox-binsh and ssl_client are continuation rows of
        # the busybox CVE; the body is trivy's table, in trivy's order.
        title, body = self.open_issue(
            "fips-base", run_id=None, findings_file=self.findings_file(DAILY_SCAN_LOG)
        )
        self.assertEqual(
            title, "fips-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        lines = DAILY_SCAN_LOG.rstrip("\n").split("\n")
        start = next(i for i, line in enumerate(lines) if line.startswith("Total: 3"))
        self.assertEqual(fenced(body), lines[start:])
        self.assertLess(body.index("Total: 3"), body.index("| busybox  "))
        self.assertLess(body.index("| busybox  "), body.index("| busybox-binsh"))
        self.assertLess(body.index("| busybox-binsh"), body.index("| ssl_client"))

    def test_a_long_table_is_capped_with_a_marker(self):
        rows = [
            "| pkg%02d | CVE-2026-%05d | MEDIUM | fixed | 1 | 2 | t |" % (i, 10000 + i)
            for i in range(70)
        ]
        content = (
            "2026-12-17T16:25:07Z\tINFO\tDetecting vulnerabilities...\n\n"
            "Total: 70 (MEDIUM: 70, HIGH: 0, CRITICAL: 0)\n\n" + "\n".join(rows) + "\n"
        )
        title, body = self.open_issue(
            run_id=None, findings_file=self.findings_file(content)
        )
        self.assertTrue(title.startswith("nginx-base: publish blocked by "), title)
        lines = content.rstrip("\n").split("\n")
        start = next(i for i, line in enumerate(lines) if line.startswith("Total: 70"))
        expected = lines[start : start + 60] + ["... truncated - see the run log"]
        self.assertEqual(fenced(body), expected)

    def test_scanner_text_cannot_close_the_fence_or_mention_anyone(self):
        content = (
            DAILY_SCAN_LOG
            + "| evil | CVE-2026-77777 | MEDIUM | fixed | 1 | 2 | x ``` @someone y |\n"
        )
        title, body = self.open_issue(
            run_id=None, findings_file=self.findings_file(content)
        )
        fences = fence_lines(body)
        self.assertEqual(len(fences), 2, body)
        lines = body.split("\n")
        for index in fences:
            self.assertEqual(set(lines[index]), {"`"}, lines[index])
            self.assertGreater(len(lines[index]), 3, lines[index])
        self.assertEqual(lines[fences[0]], lines[fences[1]])
        mention = next(i for i, line in enumerate(lines) if "@someone" in line)
        self.assertLess(fences[0], mention)
        self.assertLess(mention, fences[1])

    def test_control_bytes_are_removed_from_every_body_source(self):
        esc = chr(27)
        file_row = "| evil | CVE-2026-77778 | MEDIUM | fixed | 1 | 2 | x%s[31my |\n" % esc
        run_row = (
            "2026-10-21T15:04:52.8610571Z | evil | CVE-2026-77779 | HIGH | fixed"
            " | 1 | 2 | x%s[31my |\n" % esc
        )
        sources = {
            "file": ("CVE-2026-77778", None, DAILY_SCAN_LOG + file_row),
            "run-id": (
                "CVE-2026-77779",
                TRIVY_FAILURE.replace(
                    "2026-10-21T15:04:52.8652064Z ##[error]Process",
                    run_row + "2026-10-21T15:04:52.8652064Z ##[error]Process",
                ),
                None,
            ),
            "gate-errors": (
                "setuptools-84.0.0",
                GATE_FAILURE.replace(
                    "setuptools-84.0.0.dist-info", "setuptools-84.0.0%s[31m.dist-info" % esc
                ),
                None,
            ),
        }
        for name, (marker, job_log, file_content) in sources.items():
            with self.subTest(source=name):
                if job_log is not None:
                    self.assertIn(esc, job_log)
                    self.failed_run(job_log)
                    title, body = self.open_issue()
                else:
                    title, body = self.open_issue(
                        run_id=None, findings_file=self.findings_file(file_content)
                    )
                self.assertIn(marker, body)
                self.assertNotIn(esc, body)

    def test_a_findings_file_holding_only_a_total_line_has_no_finding_rows(self):
        # A "Total:" line is not a finding row; without CVE/GHSA rows the
        # issue must not repeat the #589 wording "no CVE findings".
        content = "Total: 3 (MEDIUM: 3, HIGH: 0, CRITICAL: 0)\n"
        title, body = self.open_issue(
            run_id=None, findings_file=self.findings_file(content)
        )
        self.assertEqual(
            title, "nginx-base: publish blocked - scanner output had no finding rows"
        )
        self.assertEqual(fenced(body), [content.rstrip("\n")])
        self.assertIn("no finding rows", self.stderr)

    def test_a_scan_cut_off_after_its_total_line_has_no_finding_rows(self):
        lines = DAILY_SCAN_LOG.split("\n")
        end = next(i for i, line in enumerate(lines) if line.startswith("Total: 3")) + 1
        content = "\n".join(lines[:end]) + "\n"
        title, body = self.open_issue(
            "fips-base", run_id=None, findings_file=self.findings_file(content)
        )
        self.assertEqual(
            title, "fips-base: publish blocked - scanner output had no finding rows"
        )
        self.assertEqual(fenced(body), lines[:end])
        self.assertIn("no finding rows", self.stderr)

    def test_a_tab_in_a_finding_row_is_kept(self):
        row = "| tabbed | CVE-2026-77781 | MEDIUM | fixed | 1 | 2 | a%sb |" % chr(9)
        title, body = self.open_issue(
            "fips-base",
            run_id=None,
            findings_file=self.findings_file(DAILY_SCAN_LOG + row + "\n"),
        )
        self.assertIn(row, fenced(body))

    def test_a_findings_file_without_finding_rows_shows_only_its_last_20_lines(self):
        lines = [
            "2026-12-17T06:12:%02dZ%sINFO%sscan progress line %02d"
            % (i, chr(9), chr(9), i)
            for i in range(30)
        ]
        title, body = self.open_issue(
            run_id=None, findings_file=self.findings_file("\n".join(lines) + "\n")
        )
        self.assertEqual(
            title, "nginx-base: publish blocked - scanner output had no finding rows"
        )
        self.assertEqual(fenced(body), lines[-20:])

    def test_the_fence_is_three_backticks_unless_the_text_needs_more(self):
        title, body = self.open_issue(
            "fips-base", run_id=None, findings_file=self.findings_file(DAILY_SCAN_LOG)
        )
        lines = body.split("\n")
        self.assertEqual([lines[i] for i in fence_lines(body)], ["`" * 3] * 2)
        row = "| evil | CVE-2026-77782 | MEDIUM | fixed | 1 | 2 | x %s y |\n" % (
            "`" * 5
        )
        title, body = self.open_issue(
            "fips-base",
            run_id=None,
            findings_file=self.findings_file(DAILY_SCAN_LOG + row),
        )
        lines = body.split("\n")
        self.assertEqual([lines[i] for i in fence_lines(body)], ["`" * 6] * 2)

    def test_a_byte_that_is_not_utf8_still_files_the_issue(self):
        # Scanner text is not guaranteed to be valid UTF-8. Under a UTF-8
        # locale some awk builds stop on such a byte, and the caller ignores
        # the script's exit status, so no issue would be filed at all.
        row = (
            b"| evil | CVE-2026-77783 | MEDIUM | fixed | 1 | 2 | x "
            + bytes([0xFF])
            + b"`" * 6
            + b" y |\n"
        )
        title, body = self.open_issue(
            "fips-base",
            run_id=None,
            findings_file=self.findings_file(DAILY_SCAN_LOG.encode() + row),
            extra_env={"LC_ALL": "en_US.UTF-8"},
        )
        # Both CVE rows are counted: the extraction and count run with byte
        # semantics, so the bad byte neither stops sed nor turns grep binary.
        self.assertEqual(
            title, "fips-base: publish blocked by 2 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-77783", body)
        lines = body.split("\n")
        self.assertEqual([lines[i] for i in fence_lines(body)], ["`" * 7] * 2)

    # Issue #591 (1a): a findings file is raw scanner output, not a job log, so
    # the job-log timestamp strip must not run on it: it would eat a row up to
    # an ISO timestamp inside the row, CVE id included.
    def test_a_timestamp_inside_a_file_row_keeps_its_cve(self):
        content = (
            "Total: 1 (MEDIUM: 1, HIGH: 0, CRITICAL: 0)\n\n"
            "| pkg | CVE-2026-55555 | MEDIUM | fixed | 1 | 2 |"
            " published 2026-12-01T00:00:00Z upstream |\n"
        )
        title, body = self.open_issue(
            run_id=None, findings_file=self.findings_file(content)
        )
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-55555", body)

    # Issue #591 (1b): trivy's own log lines are not findings, even when they
    # name a CVE.
    def test_a_trivy_log_line_naming_a_cve_is_not_a_finding(self):
        shapes = [("2026-12-17T00:00:00Z", level)
                  for level in ("DEBUG", "INFO", "WARN", "ERROR", "FATAL")]
        # Fractional seconds and a numeric UTC offset are trivy log lines too.
        shapes += [("2026-12-17T00:00:00.123Z", "WARN"),
                   ("2026-12-17T00:00:00+09:00", "WARN")]
        for stamp, level in shapes:
            with self.subTest(stamp=stamp, level=level):
                content = "%s\t%s\tskipping CVE-2026-1234 for now\n" % (stamp, level)
                title, _ = self.open_issue(
                    run_id=None, findings_file=self.findings_file(content)
                )
                self.assertEqual(
                    title, "nginx-base: publish blocked - scanner output had no finding rows"
                )

    def test_a_trivy_log_line_does_not_add_to_the_count(self):
        content = DAILY_SCAN_LOG + "2026-12-17T16:25:09Z\tWARN\tre-check CVE-2026-1234 later\n"
        title, _ = self.open_issue(
            "fips-base", run_id=None, findings_file=self.findings_file(content)
        )
        self.assertEqual(
            title, "fips-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )

    # Issue #591 (2): the count is per distinct advisory, not per line.
    def test_a_ghsa_row_and_its_url_line_count_once(self):
        content = (
            "Total: 1 (MEDIUM: 1, HIGH: 0, CRITICAL: 0)\n\n"
            "| pkg | GHSA-2x3c-4v5b-6n7m | MEDIUM | fixed | 1 | 2 | title |\n"
            "|     |                     |        |       |   |   |"
            " https://github.com/advisories/GHSA-2x3c-4v5b-6n7m |\n"
        )
        title, _ = self.open_issue(run_id=None, findings_file=self.findings_file(content))
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )

    def test_more_than_forty_findings_are_all_counted_and_the_list_is_marked(self):
        rows = "".join(
            "2026-10-21T15:04:52.86%05dZ | pkg%02d | CVE-2026-%05d | HIGH | fixed | 1 | 2 | t |\n"
            % (i, i, 20000 + i)
            for i in range(45)
        )
        log = TRIVY_FAILURE.replace(
            "2026-10-21T15:04:52.8610570Z | ca-certificates-bundle | CVE-2026-111943 | HIGH     | fixed  | 20260909-r2 | 20260909-r3 | golang: crypto/x509 |\n",
            rows,
        )
        self.failed_run(log)
        title, body = self.open_issue()
        self.assertEqual(
            title, "nginx-base: publish blocked by 45 fixable MEDIUM+ finding(s)"
        )
        # The body lists exactly 40 extracted lines, then the marker.
        shown = fenced(body)
        self.assertEqual(len(shown), 41, shown)
        self.assertEqual(shown[-1], "... truncated - see the run log")

    def test_a_file_without_a_total_line_is_capped_but_fully_counted(self):
        rows = [
            "| pkg%02d | CVE-2026-%05d | HIGH | fixed | 1 | 2 | t |" % (i, 30000 + i)
            for i in range(45)
        ]
        title, body = self.open_issue(
            run_id=None, findings_file=self.findings_file("\n".join(rows) + "\n")
        )
        self.assertEqual(
            title, "nginx-base: publish blocked by 45 fixable MEDIUM+ finding(s)"
        )
        self.assertEqual(fenced(body), sorted(rows)[:40] + ["... truncated - see the run log"])

    def test_ghsa_ids_sharing_a_first_segment_count_separately(self):
        content = (
            "Total: 2 (MEDIUM: 2, HIGH: 0, CRITICAL: 0)\n\n"
            "| a | GHSA-2x3c-4v5b-6n7m | MEDIUM | fixed | 1 | 2 | t |\n"
            "| b | GHSA-2x3c-9999-wwww | MEDIUM | fixed | 1 | 2 | t |\n"
        )
        title, _ = self.open_issue(run_id=None, findings_file=self.findings_file(content))
        self.assertEqual(
            title, "nginx-base: publish blocked by 2 fixable MEDIUM+ finding(s)"
        )

    # Review of #591, F1: on the run id path only the FIRST timestamp on a line
    # is GitHub's prefix. A timestamp inside a row (third-party advisory text)
    # must not make the strip eat the row, CVE id included.
    def test_a_timestamp_inside_a_job_log_row_keeps_its_cve(self):
        log = TRIVY_FAILURE.replace(
            "| golang: crypto/x509 |",
            "| published 2026-12-01T00:00:00Z upstream |",
        )
        self.failed_run(log)
        title, body = self.open_issue()
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertIn("CVE-2026-111943", body)

    def test_a_gate_error_keeps_text_before_an_inner_timestamp(self):
        log = GATE_FAILURE.replace(
            "      setuptools-84.0.0.dist-info",
            "      setuptools-84.0.0.dist-info built 2026-01-01T00:00:00Z here",
        )
        self.failed_run(log)
        _, body = self.open_issue()
        self.assertIn("setuptools-84.0.0.dist-info built 2026-01-01T00:00:00Z here", body)

    def test_a_trivy_log_line_with_an_inner_timestamp_is_not_a_finding(self):
        log = TRIVY_FAILURE.replace(
            "2026-10-21T15:04:52.8607307Z Total: 1",
            "2026-10-21T15:04:52.8600002Z 2026-10-21T15:04:52Z\tWARN\tseen "
            "2026-12-01T00:00:00Z again CVE-2099-7778\n"
            "2026-10-21T15:04:52.8607307Z Total: 1",
        )
        self.failed_run(log)
        title, body = self.open_issue()
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertNotIn("CVE-2099-7778", body)

    def test_a_trivy_log_line_in_a_failed_step_is_not_a_finding(self):
        log = TRIVY_FAILURE.replace(
            "2026-10-21T15:04:52.8607307Z Total: 1",
            "2026-10-21T15:04:52.8600001Z 2026-10-21T15:04:52Z\tWARN\tre-check CVE-2099-7777\n"
            "2026-10-21T15:04:52.8607307Z Total: 1",
        )
        self.failed_run(log)
        title, body = self.open_issue()
        self.assertEqual(
            title, "nginx-base: publish blocked by 1 fixable MEDIUM+ finding(s)"
        )
        self.assertNotIn("CVE-2099-7777", body)


# The failing trivy step also echoes a run-block source line that names a CVE;
# GitHub marks such lines with 36;1m and they are never findings.
ECHOED_SOURCE_FAILURE = TRIVY_FAILURE.replace(
    "2026-10-21T15:04:52.8607307Z Total: 1",
    '2026-10-21T15:04:52.8600000Z [36;1mecho "CVE-2099-9999 sits in run-block source"[0m\n'
    "2026-10-21T15:04:52.8607307Z Total: 1",
)


def fence_lines(body: str) -> list[int]:
    """Indexes of the body lines that open or close a code fence."""
    return [i for i, line in enumerate(body.split("\n")) if line.startswith("```")]


def fenced(body: str) -> list[str]:
    """The body lines between the first and the last fence line."""
    fences = fence_lines(body)
    return body.split("\n")[fences[0] + 1 : fences[-1]]


class WorkflowCallerTest(unittest.TestCase):
    def test_the_daily_verify_step_hands_over_its_scanner_output(self):
        text = (WORKFLOWS / "daily-scan-and-rebuild.yml").read_text()
        calls = [
            line.strip()
            for line in text.splitlines()
            if "publish-failure-issue.sh open" in line
        ]
        self.assertTrue(calls, "daily-scan-and-rebuild.yml no longer opens issues")
        for call in calls:
            self.assertEqual(
                call,
                'FINDINGS_FILE="$log" ./scripts/publish-failure-issue.sh open'
                ' "$base_name" "$RUN_URL" || true',
            )

    def test_the_publish_workflow_still_passes_its_run_id(self):
        text = (WORKFLOWS / "publish-base-images.yml").read_text()
        calls = [
            line for line in text.splitlines() if "publish-failure-issue.sh open" in line
        ]
        self.assertTrue(calls, "publish-base-images.yml no longer opens issues")
        for call in calls:
            self.assertIn('"$RUN_ID"', call)


if __name__ == "__main__":
    unittest.main()
