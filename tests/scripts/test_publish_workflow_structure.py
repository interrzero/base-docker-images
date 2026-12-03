"""Structure tests for .github/workflows/publish-base-images.yml.

Keyless signing and the provenance attestation live in the tag-only
sign_and_attest job, so that no job a pull request can run holds an OIDC
token (id-token) or attestations write. These tests pin that shape:

  - no job that can run on pull_request holds id-token or attestations;
  - sign_and_attest is gated on a push of a tag;
  - the release, manifest and failure-issue jobs wait for sign_and_attest;
  - report_publish_failure fires when sign_and_attest fails;
  - every steps.<id>.outputs.<name> read inside sign_and_attest names a step
    defined earlier in that job.

The test job installs nothing and its runner blocks egress except
github.com, so the workflow is read with a small stdlib-only parser built
for the shapes this file uses (block and inline needs, quoted if, block
permissions), not with PyYAML.

PUBLISH_WORKFLOW_FILE, when set, points the tests at another copy of the
workflow (for example an older revision, to show the tests fail there).

Run: python3 -m unittest discover -s tests/scripts -v
"""

from __future__ import annotations

import os
import pathlib
import re
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = pathlib.Path(
    os.environ.get("PUBLISH_WORKFLOW_FILE")
    or REPO / ".github" / "workflows" / "publish-base-images.yml"
)

TAG_ONLY = ("github.event_name == 'push'", "github.ref_type == 'tag'")
SIGNING_PERMISSIONS = ("id-token", "attestations")
DOWNSTREAM = (
    "create_release",
    "create_multiarch_manifests",
    "report_publish_failure",
    "close_publish_failure_issue",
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
    if value:
        return {"*": value}
    perms = {}
    for line in body:
        if ":" in line:
            key, val = line.strip().split(":", 1)
            perms[key.strip()] = val.strip()
    return perms


def parse_workflow(text: str) -> dict:
    """Return {"permissions": ..., "jobs": {name: job}} for this workflow's shapes."""
    lines = [strip_comment(raw) for raw in text.splitlines()]
    top_permissions = None
    jobs_at = None
    for i, line in enumerate(lines):
        if line.startswith("permissions:"):
            top_permissions = parse_permissions(
                line.split(":", 1)[1].strip(), block(lines, i, 0)
            )
        if line == "jobs:":
            jobs_at = i
            break
    jobs = {}
    if jobs_at is None:
        return {"permissions": top_permissions, "jobs": jobs}
    job_lines = block(lines, jobs_at, 0)
    header = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
    key_re = re.compile(r"^    ([A-Za-z0-9_-]+):\s*(.*)$")
    names = [(i, header.match(l).group(1)) for i, l in enumerate(job_lines) if header.match(l)]
    for n, (start, name) in enumerate(names):
        end = names[n + 1][0] if n + 1 < len(names) else len(job_lines)
        body = job_lines[start + 1 : end]
        job = {"if": None, "needs": [], "permissions": None, "steps": []}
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


def is_tag_only(condition) -> bool:
    return condition is not None and all(t in conjuncts(condition) for t in TAG_ONLY)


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
