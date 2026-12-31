"""Structure tests for .github/workflows/publish-base-images.yml.

Keyless signing and the provenance attestation live in the tag-only
sign_and_attest job, so that no job a pull request can run holds an OIDC
token (id-token) or attestations write. These tests pin that shape:

  - no job that can run on pull_request holds id-token or attestations;
  - sign_and_attest is gated on a push of a tag;
  - the release, manifest and failure-issue jobs wait for sign_and_attest;
  - report_publish_failure fires when any tag job fails (publish_image,
    sign_and_attest, create_release, create_multiarch_manifests), and
    close_publish_failure_issue runs only when all four succeeded;
  - every steps.<id>.outputs.<name> read inside sign_and_attest names a step
    defined earlier in that job;
  - sign_and_attest asserts the cosign pin, then signs, verifies, attests and
    only then moves consumer tags, all four on one fail-closed condition;
  - the signing handoff's writer, artifact name, path and reader agree, and
    sign_and_attest needs publish_image and runs the same architectures;
  - settled rulings stay in place (publish_image permissions, 7-day handoff
    retention, PR-only cosign smoke test, the reader and the two selection
    scripts as shared build inputs).

The test job installs nothing and its runner blocks egress except
github.com, so the workflow is read with a small stdlib-only parser built
for the shapes this file uses (block and inline needs, quoted if, block and
inline permissions with quoted or bare keys), not with PyYAML. A condition
with a top-level || is never treated as tag-only.

PUBLISH_WORKFLOW_FILE, when set, points the tests at another copy of the
workflow (for example an older revision, to show the tests fail there).

Run: python3 -m unittest discover -s tests/scripts -v
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = pathlib.Path(
    os.environ.get("PUBLISH_WORKFLOW_FILE")
    or REPO / ".github" / "workflows" / "publish-base-images.yml"
)

TAG_ONLY = ("github.event_name == 'push'", "github.ref_type == 'tag'")
# artifact-metadata: write lets the attestation step create its storage record;
# like the two signing scopes, no job a pull request can run may hold it.
SIGNING_PERMISSIONS = ("id-token", "attestations", "artifact-metadata")
DOWNSTREAM = (
    "create_release",
    "create_multiarch_manifests",
    "report_publish_failure",
    "close_publish_failure_issue",
)
# Every job a tag run needs to publish an image completely.
TAG_JOBS = (
    "publish_image",
    "sign_and_attest",
    "create_release",
    "create_multiarch_manifests",
)
STEP_OUTPUT_REF = re.compile(r"steps\.([A-Za-z0-9_-]+)\.outputs\.")


def strip_comment(line: str) -> str:
    """Drop a YAML comment: '#' at line start or after whitespace, outside quotes."""
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i].rstrip()
    return line.rstrip()


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    if value.startswith("${{") and value.endswith("}}"):
        value = value[3:-2]
    return value.strip()


def block(lines: list, start: int, parent_indent: int) -> list:
    """Lines after index start that are indented deeper than parent_indent."""
    out = []
    for line in lines[start + 1 :]:
        if line.strip() and indent_of(line) <= parent_indent:
            break
        out.append(line)
    return out


def parse_permissions(value: str, body: list):
    """Block or inline permissions as {scope: level}; a bare word as {"*": word}.

    Keys and values are unquoted, so `"id-token": write` counts as id-token,
    and an inline map `{ contents: read, id-token: write }` is parsed into its
    scopes instead of being stored as one opaque string.
    """
    value = value.strip()
    if value.startswith("{") and value.endswith("}"):
        perms = {}
        for pair in value[1:-1].split(","):
            if ":" in pair:
                key, val = pair.split(":", 1)
                perms[unquote(key)] = unquote(val)
        return perms
    if value:
        return {"*": unquote(value)}
    perms = {}
    for line in body:
        if ":" in line:
            key, val = line.strip().split(":", 1)
            perms[unquote(key)] = unquote(val)
    return perms


def parse_workflow(text: str) -> dict:
    """Return {"permissions": ..., "jobs": {name: job}} for this workflow's shapes."""
    lines = [strip_comment(raw) for raw in text.splitlines()]
    top_permissions = None
    jobs_at = None
    for i, line in enumerate(lines):
        m = re.match(r"""^["']?permissions["']?:(.*)$""", line)
        if m:
            value, sub = m.group(1).strip(), block(lines, i, 0)
            if value.startswith("{") and not value.endswith("}"):
                value = " ".join([value] + [s.strip() for s in sub if s.strip()])
                sub = []
            top_permissions = parse_permissions(value, sub)
        if re.match(r"""^["']?jobs["']?:\s*$""", line):
            jobs_at = i
            break
    jobs = {}
    if jobs_at is None:
        return {"permissions": top_permissions, "jobs": jobs}
    job_lines = block(lines, jobs_at, 0)
    # Job names and job keys quoted or not ("permissions": is the same key).
    header = re.compile(r"""^  ["']?([A-Za-z0-9_-]+)["']?:\s*$""")
    key_re = re.compile(r"""^    ["']?([A-Za-z0-9_-]+)["']?:\s*(.*)$""")
    names = [(i, header.match(l).group(1)) for i, l in enumerate(job_lines) if header.match(l)]
    for n, (start, name) in enumerate(names):
        end = names[n + 1][0] if n + 1 < len(names) else len(job_lines)
        body = job_lines[start + 1 : end]
        job = {"if": None, "needs": [], "permissions": None, "steps": [],
               "text": "\n".join(body)}
        for i, line in enumerate(body):
            m = key_re.match(line)
            if not m:
                continue
            key, value = m.group(1), m.group(2).strip()
            sub = block(body, i, 4)
            if key == "if":
                if value in (">", ">-", "|", "|-"):
                    value = " ".join(s.strip() for s in sub if s.strip())
                job["if"] = unquote(value)
            elif key == "needs":
                if value.startswith("["):
                    job["needs"] = [v.strip() for v in value.strip("[]").split(",") if v.strip()]
                elif value:
                    job["needs"] = [value]
                else:
                    job["needs"] = [s.strip()[1:].strip() for s in sub if s.strip().startswith("-")]
            elif key == "permissions":
                # A flow map may open on the key line and close lines later.
                if value.startswith("{") and not value.endswith("}"):
                    value = " ".join([value] + [s.strip() for s in sub if s.strip()])
                    sub = []
                job["permissions"] = parse_permissions(value, sub)
            elif key == "steps":
                job["steps"] = parse_steps(sub)
        jobs[name] = job
    return {"permissions": top_permissions, "jobs": jobs}


def parse_steps(body: list) -> list:
    """Split a steps: block into [{"id": str|None, "text": str}] in order."""
    steps = []
    step_indent = None
    for line in body:
        if not line.strip():
            continue
        stripped = line.lstrip(" ")
        if stripped.startswith("- ") and (step_indent is None or indent_of(line) == step_indent):
            step_indent = indent_of(line)
            steps.append({"id": None, "text": ""})
            stripped = stripped[2:]
            if stripped.startswith("id:"):
                steps[-1]["id"] = unquote(stripped[3:])
        elif steps and indent_of(line) == step_indent + 2 and stripped.startswith("id:"):
            steps[-1]["id"] = unquote(stripped[3:])
        if steps:
            steps[-1]["text"] += line + "\n"
    return steps


def conjuncts(condition: str) -> set:
    """Top-level && terms of an expression, whitespace-normalised."""
    terms, depth, quote, current = [], 0, "", ""
    i = 0
    while i < len(condition):
        ch = condition[i]
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and condition.startswith("&&", i):
            terms.append(current)
            current = ""
            i += 2
            continue
        current += ch
        i += 1
    terms.append(current)
    return {" ".join(t.split()) for t in terms if t.strip()}


def has_top_level_or(condition: str) -> bool:
    """True when the expression has an || outside quotes and parentheses."""
    depth, quote = 0, ""
    for i, ch in enumerate(condition):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and condition.startswith("||", i):
            return True
    return False


def is_tag_only(condition) -> bool:
    # A top-level || makes the && terms optional (`pull_request || a && b`),
    # so such a condition is never tag-only, whatever its conjuncts are.
    return (
        condition is not None
        and not has_top_level_or(condition)
        and all(t in conjuncts(condition) for t in TAG_ONLY)
    )


def step_fields(step: dict) -> dict:
    """Top-level keys of one step ({"name": ..., "if": ...}), values unquoted."""
    lines = step["text"].splitlines()
    key_indent = indent_of(lines[0]) + 2
    fields = {}
    for i, line in enumerate(lines):
        if i == 0:
            text, ind = line.lstrip(" ")[2:], key_indent
        else:
            text, ind = line.strip(), indent_of(line)
        # Keys quoted or not: "continue-on-error": true is the same key.
        m = re.match(r"""^["']?([A-Za-z0-9_-]+)["']?\s*:(.*)$""", text)
        if m and ind == key_indent:
            fields[m.group(1)] = unquote(m.group(2))
    return fields


def find_step(steps: list, name: str):
    """(index, step) of the step whose name starts with name, else (None, None)."""
    for i, step in enumerate(steps):
        if step_fields(step).get("name", "").startswith(name):
            return i, step
    return None, None


def held_signing_permissions(job: dict, top) -> list:
    perms = job["permissions"] if job["permissions"] is not None else (top or {})
    if perms.get("*") == "write-all":
        return list(SIGNING_PERMISSIONS)
    return [p for p in SIGNING_PERMISSIONS if perms.get(p, "none") != "none"]


class ParserSelfTest(unittest.TestCase):
    """The parser must not be fooled by comments, quotes or an || condition."""

    SAMPLE = (
        "on:\n  pull_request:\njobs:\n"
        "  a:\n"
        "    if: \"github.event_name == 'push' || github.ref_type == 'tag'\"\n"
        "    permissions:\n"
        "      # id-token: write would be wrong here\n"
        "      contents: read\n"
        "    steps:\n"
        "      - name: one\n        id: first\n        run: echo\n"
        "      - id: second\n        run: echo ${{ steps.first.outputs.x }}\n"
        "  b:\n"
        "    needs:\n      - a\n"
        "    if: github.event_name == 'push' && github.ref_type == 'tag'\n"
        "    permissions:\n      id-token: write\n"
    )

    def test_parser_shapes(self) -> None:
        wf = parse_workflow(self.SAMPLE)
        self.assertEqual(sorted(wf["jobs"]), ["a", "b"])
        self.assertEqual(held_signing_permissions(wf["jobs"]["a"], None), [])
        self.assertEqual(held_signing_permissions(wf["jobs"]["b"], None), ["id-token"])
        self.assertFalse(is_tag_only(wf["jobs"]["a"]["if"]))
        self.assertTrue(is_tag_only(wf["jobs"]["b"]["if"]))
        self.assertEqual(wf["jobs"]["b"]["needs"], ["a"])
        self.assertEqual([s["id"] for s in wf["jobs"]["a"]["steps"]], ["first", "second"])
        self.assertEqual(step_fields(wf["jobs"]["a"]["steps"][0])["name"], "one")

    def test_quoted_permission_key_is_held(self) -> None:
        sample = "jobs:\n  a:\n    permissions:\n      \"id-token\": write\n"
        job = parse_workflow(sample)["jobs"]["a"]
        self.assertEqual(held_signing_permissions(job, None), ["id-token"])

    def test_inline_permissions_are_parsed(self) -> None:
        sample = "jobs:\n  a:\n    permissions: { contents: read, id-token: write }\n"
        job = parse_workflow(sample)["jobs"]["a"]
        self.assertEqual(held_signing_permissions(job, None), ["id-token"])
        empty = parse_workflow("jobs:\n  a:\n    permissions: {}\n")["jobs"]["a"]
        self.assertEqual(held_signing_permissions(empty, None), [])

    def test_quoted_job_level_permissions_key_is_held(self) -> None:
        sample = "jobs:\n  a:\n    \"permissions\":\n      id-token: write\n"
        job = parse_workflow(sample)["jobs"]["a"]
        self.assertEqual(held_signing_permissions(job, None), ["id-token"])

    def test_multi_line_flow_permissions_are_parsed(self) -> None:
        sample = "jobs:\n  a:\n    permissions: { contents: read,\n      id-token: write }\n"
        job = parse_workflow(sample)["jobs"]["a"]
        self.assertEqual(held_signing_permissions(job, None), ["id-token"])
        top = parse_workflow("permissions: {\n  id-token: write }\njobs:\n  a:\n    steps:\n")
        self.assertEqual(top["permissions"].get("id-token"), "write")

    def test_a_quoted_job_name_is_its_own_job(self) -> None:
        sample = ("jobs:\n  first:\n    permissions:\n      contents: read\n"
                  "  \"a\":\n    permissions:\n      id-token: write\n")
        wf = parse_workflow(sample)
        self.assertEqual(sorted(wf["jobs"]), ["a", "first"])
        self.assertEqual(held_signing_permissions(wf["jobs"]["first"], None), [])

    def test_quoted_step_keys_are_seen(self) -> None:
        step = {"text": "      - name: x\n        \"continue-on-error\": true\n        'if': always()\n"}
        fields = step_fields(step)
        self.assertEqual(fields.get("continue-on-error"), "true")
        self.assertEqual(fields.get("if"), "always()")

    def test_top_level_or_is_not_tag_only(self) -> None:
        cond = ("github.event_name == 'pull_request' || github.actor != '' && "
                "github.event_name == 'push' && github.ref_type == 'tag'")
        self.assertFalse(is_tag_only(cond))
        # An || inside quotes or parentheses is not top level.
        self.assertTrue(is_tag_only(
            "github.event_name == 'push' && github.ref_type == 'tag' && "
            "(inputs.a || inputs.b)"
        ))


class PublishWorkflowStructureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.workflow = parse_workflow(WORKFLOW.read_text())
        cls.jobs = cls.workflow["jobs"]

    def job(self, name: str) -> dict:
        if name not in self.jobs:
            self.fail("job %s is missing from %s" % (name, WORKFLOW))
        return self.jobs[name]

    def test_workflow_parses_into_jobs(self) -> None:
        self.assertIn("publish_image", self.jobs)
        self.assertGreater(len(self.jobs), 5)

    def test_no_pull_request_job_holds_id_token_or_attestations(self) -> None:
        offenders = []
        for name, job in self.jobs.items():
            if is_tag_only(job["if"]):
                continue
            held = held_signing_permissions(job, self.workflow["permissions"])
            if held:
                offenders.append("%s holds %s" % (name, ", ".join(held)))
        self.assertEqual(offenders, [], "jobs that can run on pull_request")

    def test_sign_and_attest_is_tag_only(self) -> None:
        self.assertTrue(is_tag_only(self.job("sign_and_attest")["if"]))

    def test_downstream_jobs_need_sign_and_attest(self) -> None:
        missing = [n for n in DOWNSTREAM if "sign_and_attest" not in self.job(n)["needs"]]
        self.assertEqual(missing, [])

    def test_report_publish_failure_fires_on_sign_and_attest_failure(self) -> None:
        condition = " ".join((self.job("report_publish_failure")["if"] or "").split())
        self.assertIn("needs.sign_and_attest.result == 'failure'", condition)

    # Issue #614 was closed while create_multiarch_manifests had failed: any
    # tag job's failure must open (or keep) the issue.
    def test_report_publish_failure_fires_on_any_tag_job_failure(self) -> None:
        job = self.job("report_publish_failure")
        condition = " ".join((job["if"] or "").split())
        for name in TAG_JOBS:
            with self.subTest(job=name):
                self.assertIn(name, job["needs"])
                self.assertIn("needs.%s.result == 'failure'" % name, condition)

    def test_sign_and_attest_checks_cosign_pin_before_signing(self) -> None:
        # The tag path signs with whatever cosign is on PATH; a step must assert
        # it reports exactly the pinned version (as the PR smoke step does)
        # before anything is signed. Comments do not count, only run lines.
        steps = self.job("sign_and_attest")["steps"]

        def code(step: dict) -> str:
            return "\n".join(strip_comment(line) for line in step["text"].splitlines())

        check = next(
            (i for i, s in enumerate(steps)
             if "check-cosign-pins.sh" in code(s) and "GitVersion" in code(s)),
            None,
        )
        sign = next(
            (i for i, s in enumerate(steps)
             if "name: Sign container image with cosign" in s["text"]),
            None,
        )
        self.assertIsNotNone(sign, "sign step not found in sign_and_attest")
        self.assertIsNotNone(check, "no cosign pin assertion step in sign_and_attest")
        self.assertLess(check, sign, "the pin assertion must run before signing")
        body = code(steps[check])
        self.assertIn('if [ -z "${installed}" ] || [ "${installed#v}" != "${pin#v}" ]; then', body)
        self.assertIn("exit 1", body)
        # It must run whenever cosign is installed, i.e. on the install step's condition.
        _, install = find_step(steps, "Install cosign")
        self.assertEqual(step_fields(steps[check]).get("if"), step_fields(install).get("if"))

    # --- A visible consumer tag is always signed, verified and attested first.
    SIGN_CHAIN = (
        "Sign container image with cosign",
        "Verify the signature is present and verifiable",
        "Generate artifact attestation",
        "Apply consumer tags now that the image is signed",
    )

    def test_sign_verify_attest_then_apply_tags_in_order(self) -> None:
        steps = self.job("sign_and_attest")["steps"]
        found = [find_step(steps, name)[0] for name in self.SIGN_CHAIN]
        self.assertNotIn(None, found, dict(zip(self.SIGN_CHAIN, found)))
        self.assertEqual(found, sorted(found), "sign < verify < attest < apply tags")

    def test_sign_chain_steps_share_one_fail_closed_condition(self) -> None:
        steps = self.job("sign_and_attest")["steps"]
        conditions = set()
        for name in self.SIGN_CHAIN:
            fields = step_fields(find_step(steps, name)[1])
            cond = " ".join(fields.get("if", "").split())
            for bad in ("always()", "failure()", "cancelled()"):
                self.assertNotIn(bad, cond, name)
            self.assertNotIn("continue-on-error", fields, name)
            self.assertTrue(is_tag_only(cond), name)
            self.assertIn("steps.handoff.outputs.image_exists != 'true'", cond, name)
            conditions.add(cond)
        self.assertEqual(len(conditions), 1, "all four steps must run on the same condition")

    def test_no_signing_gate_step_continues_on_error(self) -> None:
        # Every step of sign_and_attest (the pin check, the handoff reader, the
        # sign chain) and the PR-side gate steps of publish_image must fail the
        # job when they fail; continue-on-error would make them advisory.
        gates = [("sign_and_attest", s) for s in self.job("sign_and_attest")["steps"]]
        for name in ("Record the signing handoff", "Smoke-test pinned cosign",
                     "Rehearse the signing handoff reader"):
            gates.append(("publish_image", find_step(self.job("publish_image")["steps"], name)[1]))
        for job, step in gates:
            self.assertIsNotNone(step, job)
            fields = step_fields(step)
            self.assertNotIn("continue-on-error", fields, "%s: %s" % (job, fields.get("name")))

    # --- The writer -> artifact -> reader contract of the tag path.
    def test_handoff_artifact_names_and_paths_pair_up(self) -> None:
        _, upload = find_step(self.job("publish_image")["steps"], "Upload the signing handoff")
        _, download = find_step(self.job("sign_and_attest")["steps"], "Download the signing handoff")
        self.assertIsNotNone(upload)
        self.assertIsNotNone(download)
        name_re = re.compile(r"^\s+name:\s*(signing-handoff-\S.*)$", re.M)
        path_re = re.compile(r"^\s+path:\s*(\S.*?)\s*$", re.M)
        self.assertEqual(name_re.findall(upload["text"]), name_re.findall(download["text"]))
        self.assertEqual(len(name_re.findall(upload["text"])), 1)
        up = path_re.search(upload["text"]).group(1).rstrip("/")
        down = path_re.search(download["text"]).group(1).rstrip("/")
        self.assertEqual(up, down)
        self.assertEqual(down, "${{ runner.temp }}/signing-handoff")
        _, reader = find_step(self.job("sign_and_attest")["steps"], "Read and validate the signing handoff")
        self.assertIn('read-signing-handoff.sh "${RUNNER_TEMP}/signing-handoff"', reader["text"])

    def test_writer_writes_the_files_the_reader_requires(self) -> None:
        _, writer = find_step(self.job("publish_image")["steps"], "Record the signing handoff")
        written = set(re.findall(r'> "\$\{dir\}/([A-Za-z0-9_-]+)"', writer["text"]))
        reader_src = (REPO / "scripts" / "read-signing-handoff.sh").read_text()
        m = re.search(r"^for f in ([A-Za-z0-9_ -]+); do$", reader_src, re.M)
        self.assertIsNotNone(m, "reader's required-file loop not found")
        self.assertEqual(written, set(m.group(1).split()))
        self.assertEqual(written, {"digest", "tags", "image-exists"})

    def test_sign_and_attest_needs_publish_image(self) -> None:
        # Ruling B4: one failed architecture leg blocks signing of both.
        self.assertIn("publish_image", self.job("sign_and_attest")["needs"])

    def test_sign_and_attest_matrix_matches_publish_image(self) -> None:
        plat = re.compile(r"^\s+- platform:\s*(\S+)\s*\n\s+runner:\s*(\S+)", re.M)
        publish = plat.findall(self.job("publish_image")["text"])
        sign = plat.findall(self.job("sign_and_attest")["text"])
        self.assertEqual(len(publish), 2)
        self.assertEqual(sign, publish)

    def test_sign_and_attest_holds_signing_permissions(self) -> None:
        perms = self.job("sign_and_attest")["permissions"]
        self.assertEqual(perms.get("id-token"), "write")
        self.assertEqual(perms.get("attestations"), "write")
        # Owner 2026-12-28: without it every attestation step logs
        # "Failed to create storage record ... artifact-metadata:write".
        self.assertEqual(perms.get("artifact-metadata"), "write")

    # --- Settled rulings and PR-side checks that must not silently go away.
    def test_publish_image_permissions_are_exactly_b5(self) -> None:
        self.assertEqual(
            self.job("publish_image")["permissions"],
            {"contents": "read", "packages": "write", "actions": "read"},
        )

    def test_signing_handoff_retention_is_seven_days(self) -> None:
        _, upload = find_step(self.job("publish_image")["steps"], "Upload the signing handoff")
        self.assertRegex(upload["text"], r"(?m)^\s+retention-days:\s*7\s*$")

    def test_pr_cosign_install_and_smoke_run_on_pull_requests(self) -> None:
        steps = self.job("publish_image")["steps"]
        for name in ("Install cosign", "Smoke-test pinned cosign"):
            _, step = find_step(steps, name)
            self.assertIsNotNone(step, name)
            cond = " ".join(step_fields(step).get("if", "").split())
            self.assertEqual(cond, "github.event_name == 'pull_request'", name)

    def test_pr_smoke_step_asserts_the_pin_and_rejects_tampering(self) -> None:
        _, smoke = find_step(self.job("publish_image")["steps"], "Smoke-test pinned cosign")
        text = smoke["text"]
        self.assertIn("./scripts/check-cosign-pins.sh", text)
        self.assertIn('"${installed#v}" != "${pin#v}"', text)
        self.assertIn("cosign verified a tampered blob", text)
        self.assertGreaterEqual(text.count("exit 1"), 2)

    def test_record_handoff_runs_the_pin_check_on_every_event(self) -> None:
        _, writer = find_step(self.job("publish_image")["steps"], "Record the signing handoff")
        self.assertNotIn("if", step_fields(writer), "must run on pull requests and tags")
        self.assertIn('pin="$(./scripts/check-cosign-pins.sh', writer["text"])

    def test_repository_is_lower_cased_before_reading_the_handoff(self) -> None:
        lower = "tr '[:upper:]' '[:lower:]'"
        _, reader = find_step(self.job("sign_and_attest")["steps"], "Read and validate the signing handoff")
        _, rehearsal = find_step(self.job("publish_image")["steps"], "Rehearse the signing handoff reader")
        self.assertIn(lower, reader["text"])
        self.assertIn(lower, rehearsal["text"])

    # Close only when every tag job succeeded; each term a top-level conjunct.
    def test_close_issue_waits_for_every_tag_job_to_succeed(self) -> None:
        job = self.job("close_publish_failure_issue")
        condition = job["if"] or ""
        terms = conjuncts(condition)
        self.assertFalse(has_top_level_or(condition))
        for name in TAG_JOBS:
            with self.subTest(job=name):
                self.assertIn(name, job["needs"])
                self.assertIn("needs.%s.result == 'success'" % name, terms)

    def test_handoff_reader_is_a_shared_build_input(self) -> None:
        # A fix-forward to the reader alone must rebuild every image, since the
        # reader decides whether any image can be signed and tagged.
        out = subprocess.run(
            ["bash", str(REPO / "scripts" / "image-build-inputs.sh"), "shared"],
            cwd=REPO, capture_output=True, text=True, check=True,
        ).stdout.split()
        self.assertIn("scripts/read-signing-handoff.sh", out)

    def test_selection_scripts_are_shared_build_inputs(self) -> None:
        # A merge that changes either selection script re-tags every image.
        out = subprocess.run(
            ["bash", str(REPO / "scripts" / "image-build-inputs.sh"), "shared"],
            cwd=REPO, capture_output=True, text=True, check=True,
        ).stdout.split()
        self.assertIn("scripts/select-pr-images.sh", out)
        self.assertIn("scripts/image-build-inputs.sh", out)

    def test_publish_image_reads_only_per_leg_values(self) -> None:
        # Each publish_image leg builds the image of its own matrix tag. A
        # read of a single-valued generate-matrix output (tag, image-base-name)
        # would make every PR leg build or test the FIRST image; only the
        # list (tags) and the deprecation flag may be read from there.
        text = self.job("publish_image")["text"]
        single = re.findall(
            r"needs\.generate-matrix\.outputs\.(?!(?:tags|is_deprecated)\b)[A-Za-z0-9_-]+",
            text,
        )
        self.assertEqual(single, [], "publish_image reads a single-image output")
        self.assertRegex(text, r"(?m)^      TAG: \$\{\{ matrix\.tag \}\}$")
        _, context = find_step(self.job("publish_image")["steps"], "Parse image context")
        self.assertIsNotNone(context, "publish_image has no Parse image context step")
        self.assertEqual(context["id"], "context")
        self.assertRegex(context["text"], r"(?m)^\s+tag: \$\{\{ env\.TAG \}\}$")

    def test_publish_image_is_skipped_on_an_empty_tag_list(self) -> None:
        # fromJSON of "[]" gives a matrix with no legs, so the job must be
        # skipped by its if (a PR that changes no image), together with the
        # deprecation guard.
        condition = self.job("publish_image")["if"] or ""
        terms = conjuncts(condition)
        self.assertIn("needs.generate-matrix.outputs.tags != '[]'", terms)
        self.assertIn("needs.generate-matrix.outputs.is_deprecated != 'true'", terms)
        self.assertFalse(has_top_level_or(condition))

    def test_generate_matrix_exposes_the_tags_output(self) -> None:
        self.assertRegex(
            self.job("generate-matrix")["text"],
            r"(?m)^      tags: \$\{\{ steps\.set-tag\.outputs\.tags \}\}$",
        )

    def test_publish_image_matrix_is_tag_by_platform(self) -> None:
        # One leg per (tag, platform); include only attaches each platform's
        # native runner and must not add or drop a platform.
        text = self.job("publish_image")["text"]
        self.assertRegex(
            text,
            r"(?m)^        tag: \$\{\{ fromJSON\(needs\.generate-matrix\.outputs\.tags\) \}\}$",
        )
        self.assertRegex(text, r"(?m)^        platform: \[linux/amd64, linux/arm64\]$")
        pairs = re.findall(r"(?m)^\s+- platform:\s*(\S+)\s*\n\s+runner:\s*(\S+)\s*$", text)
        self.assertEqual(
            pairs,
            [("linux/amd64", "ubuntu-latest"), ("linux/arm64", "ubuntu-24.04-arm")],
        )
        self.assertRegex(text, r"(?m)^    runs-on: \$\{\{ matrix\.runner \}\}$")

    # create_multiarch_manifests builds the universal tags from the images
    # this run signed. Each sign_and_attest leg fills only its own
    # architecture's outputs (a matrix job's outputs are combined across legs
    # and an empty output is not set), straight from the validated handoff.
    def test_sign_and_attest_exposes_each_legs_signed_image_per_arch(self) -> None:
        text = self.job("sign_and_attest")["text"]
        for arch in ("amd64", "arm64"):
            for name, output in (("signed-digest", "digest"), ("image-exists", "image_exists")):
                with self.subTest(arch=arch, name=name):
                    self.assertRegex(
                        text,
                        r"(?m)^      %s-%s: \$\{\{ matrix\.platform == 'linux/%s' && "
                        r"steps\.handoff\.outputs\.%s \|\| '' \}\}$" % (name, arch, arch, output),
                    )

    def test_manifest_steps_read_this_runs_signed_images(self) -> None:
        text = self.job("create_multiarch_manifests")["text"]
        self.assertIn("sign_and_attest", self.job("create_multiarch_manifests")["needs"])
        for arch in ("amd64", "arm64"):
            for env, output in (("SIGNED_DIGEST", "signed-digest"), ("IMAGE_EXISTS", "image-exists")):
                line = re.compile(
                    r"(?m)^          CTX_%s_%s: \$\{\{ needs\.sign_and_attest\.outputs\.%s-%s \}\}$"
                    % (env, arch.upper(), output, arch)
                )
                with self.subTest(arch=arch, env=env):
                    # Once in "Create multi-arch manifests", once in "Verify".
                    self.assertEqual(len(line.findall(text)), 2, text)

    def test_sign_and_attest_step_outputs_are_defined_earlier(self) -> None:
        defined, bad = set(), []
        for step in self.job("sign_and_attest")["steps"]:
            for ref in STEP_OUTPUT_REF.findall(step["text"]):
                if ref not in defined:
                    bad.append("steps.%s (in step %s)" % (ref, step["id"]))
            if step["id"]:
                defined.add(step["id"])
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
