"""Behaviour tests for the multi-arch manifest steps in publish-base-images.yml.

The create_multiarch_manifests job joins each image's two per-architecture
images into the universal tags consumers pull (<image>:<version>, :latest,
:<major>, :<minor>). These tests lift the run: blocks of its two steps,
"Create multi-arch manifests" and "Verify multi-arch manifests", out of the
workflow and execute them against a fake docker placed first on PATH, so the
shell logic itself is exercised, not just its text.

Why (2026-12-31): the step used `docker manifest create` + `docker manifest
push`, which can only MOUNT each blob from the per-arch repository into the
universal one. GHCR intermittently refused those mounts (HTTP 202 instead of
201, "error mounting ...") and once rejected a manifest put with "manifest
blob unknown"; the step failed once and gave up, and the universal
nodejs-24-base and nodejs-26-base :latest stayed on a build with a fixable CVE
while the per-arch images were already clean. It also read the per-arch tags
by NAME, so two overlapping publish runs of one image (release/x/v1 and
release/x/v1+rebuild run in parallel) could join one build's amd64 image with
another build's arm64 image, or move a universal tag back to the older build.

What is pinned:
  - each universal tag is written with `docker buildx imagetools create`,
    which copies a blob when the registry refuses to mount it (never
    `docker manifest create` or `push`);
  - it is written from THIS run's images: for each architecture the image
    manifest inside the index its sign_and_attest leg signed, read by digest
    (job outputs signed-digest-<arch> / image-exists-<arch>);
  - before the first write every per-arch tag must still point at this run's
    image; one moved by a newer run fails the step and nothing is written;
  - a leg that published nothing (image-exists true) reads that
    architecture's per-arch tags by name, as before; an empty or malformed
    digest without image-exists true, or any other image-exists value, is an
    error, never a fall back to reading by name;
  - a refused write is retried, at most 3 attempts per tag, with a growing
    pause, and the step fails with an error naming the tag when all 3 fail;
    later tags are not attempted after one has failed for good;
  - a per-arch tag without exactly one linux/<arch> image manifest fails the
    step before anything is written;
  - without version tags only :<version> and :latest are written;
  - the verify step fails unless every universal tag lists exactly the image
    it was meant to be built from (this run's signed image, or the per-arch
    tag of the same name for a leg that published nothing), for both
    architectures: one stale tag, a missing architecture or an extra entry
    each fail it.

PUBLISH_WORKFLOW_FILE, when set, points the tests at another copy of the
workflow (for example an older revision, to show the tests fail there).

Run: python3 -m unittest discover -s tests/scripts -v
"""

from __future__ import annotations

import os
import pathlib
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parents[2]
WORKFLOW = pathlib.Path(
    os.environ.get("PUBLISH_WORKFLOW_FILE")
    or REPO / ".github" / "workflows" / "publish-base-images.yml"
)
CREATE_STEP = "- name: Create multi-arch manifests"
VERIFY_STEP = "- name: Verify multi-arch manifests"

REGISTRY = "ghcr.io"
REPOSITORY = "example-org/example-images"
IMAGE = "alpha"
BASE = f"{REGISTRY}/{REPOSITORY}"
UNIVERSAL = f"{BASE}/{IMAGE}"
IMAGES = {"amd64": f"{BASE}/{IMAGE}-linux-amd64", "arm64": f"{BASE}/{IMAGE}-linux-arm64"}
TAGS = ("v1.2.3", "latest", "v1", "v1.2")
# The per-arch indexes this run's sign_and_attest legs signed.
RUN_INDEX = {"amd64": "sha256:" + "c" * 64, "arm64": "sha256:" + "d" * 64}
# Image manifest digests: the last hex digit says which image it is.
#   0        this run's image (the child of RUN_INDEX)
#   1 to 4   an earlier run's image per tag (what a by-name leg reads)
#   7        a newer run's image (a per-arch tag that moved)
#   8, 9     wrong entries planted in a universal tag
DIGIT = {"v1.2.3": "1", "latest": "2", "v1": "3", "v1.2": "4"}
FILL = {"amd64": "a", "arm64": "b"}


def image(arch: str, digit: str) -> str:
    return "sha256:" + FILL[arch] * 63 + digit


def run_image(arch: str) -> str:
    return image(arch, "0")


def by_name_image(arch: str, tag: str) -> str:
    return image(arch, DIGIT[tag])


# A fake docker that answers the calls the two steps make and records every
# call (one line each) in FAKE_LOG.
#   manifest inspect <per-arch repo>@<digest>   this run's signed index: its
#       linux image manifest (digit 0) plus an attestation manifest. Any other
#       well-formed digest is "manifest unknown"; a malformed one is an
#       invalid reference. FAKE_SIGNED_DROP_ARCH=<arch> leaves the image out.
#   manifest inspect <per-arch repo>:<tag>      an index of the image that tag
#       points at plus an attestation manifest: this run's image, or the
#       per-tag image for an architecture listed in FAKE_BYNAME_ARCHS, or a
#       newer run's image for tag FAKE_MOVED_TAG (architecture FAKE_MOVED_ARCH
#       when set). FAKE_DROP_ARCH=<arch> leaves the image out (only for tag
#       FAKE_DROP_TAG when that is set); FAKE_DOUBLE_ARCH=<arch> lists it twice.
#   manifest inspect <universal>:<tag>          the index a correct write
#       leaves: per architecture the same image as the per-arch tag (this
#       run's image instead of a moved one with FAKE_UNI_IGNORE_MOVED=1).
#       FAKE_UNI_AMD64 / FAKE_UNI_ARM64 override a digest for every tag,
#       FAKE_UNI_STALE_TAG=<tag> lists an old amd64 image for that tag only,
#       FAKE_UNI_DROP_ARCH=<arch> leaves an architecture out and
#       FAKE_UNI_EXTRA_ARCH=<arch> adds a second entry for it.
#   buildx imagetools create ...                fails while its call count is
#       at most FAKE_FAIL_FIRST (default 0), then succeeds.
#   manifest create / manifest push             succeed (the old commands;
#       the tests assert they are never called).
FAKE_DOCKER = r"""#!/usr/bin/env bash
log="${FAKE_LOG:?}"
printf '%s\n' "$*" >> "$log"
index() {
  local first=1 entry
  printf '{"manifests":['
  for entry in "$@"; do
    [ "$first" -eq 1 ] || printf ','
    first=0
    printf '{"digest":"%s","platform":{"architecture":"%s","os":"%s"}}' \
      "${entry%%|*}" "$(cut -d'|' -f2 <<< "$entry")" "${entry##*|}"
  done
  printf ']}\n'
}
image() {
  local fill=a
  [ "$1" = arm64 ] && fill=b
  printf 'sha256:%s%s\n' "$(printf "%063d" 0 | tr 0 "$fill")" "$2"
}
digit() {
  case "$1" in
    v1.2.3) echo 1 ;; latest) echo 2 ;; v1) echo 3 ;; v1.2) echo 4 ;; *) echo 6 ;;
  esac
}
# The image a per-arch tag points at: <arch> <tag> [ignore-moved]
tag_image() {
  if [ -n "${FAKE_MOVED_TAG:-}" ] && [ "$FAKE_MOVED_TAG" = "$2" ] && [ -z "${3:-}" ] \
     && { [ -z "${FAKE_MOVED_ARCH:-}" ] || [ "$FAKE_MOVED_ARCH" = "$1" ]; }; then
    image "$1" 7
  elif [[ " ${FAKE_BYNAME_ARCHS:-} " == *" $1 "* ]]; then
    image "$1" "$(digit "$2")"
  else
    image "$1" 0
  fi
}
attestation="sha256:$(printf '%064d' 0)"
case "$1 $2" in
  "manifest inspect")
    ref="$3"
    case "$ref" in
      *-linux-amd64@*|*-linux-arm64@*)
        arch=amd64; run_index="$FAKE_RUN_INDEX_AMD64"
        case "$ref" in *-linux-arm64@*) arch=arm64; run_index="$FAKE_RUN_INDEX_ARM64" ;; esac
        digest="${ref##*@}"
        if ! [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
          echo "invalid reference format: $ref" >&2
          exit 1
        fi
        if [ "$digest" != "$run_index" ]; then
          echo "manifest unknown: $ref" >&2
          exit 1
        fi
        if [ "${FAKE_SIGNED_DROP_ARCH:-}" = "$arch" ]; then
          index "$attestation|unknown|unknown"
        else
          index "$(image "$arch" 0)|$arch|linux" "$attestation|unknown|unknown"
        fi
        exit 0 ;;
      *-linux-amd64:*) arch=amd64 ;;
      *-linux-arm64:*) arch=arm64 ;;
      *)
        tag="${ref##*:}"
        entries=()
        for arch in amd64 arm64; do
          [ "${FAKE_UNI_DROP_ARCH:-}" = "$arch" ] && continue
          d="$(tag_image "$arch" "$tag" "${FAKE_UNI_IGNORE_MOVED:-}")"
          [ "$arch" = amd64 ] && [ -n "${FAKE_UNI_AMD64:-}" ] && d="$FAKE_UNI_AMD64"
          [ "$arch" = arm64 ] && [ -n "${FAKE_UNI_ARM64:-}" ] && d="$FAKE_UNI_ARM64"
          [ "$arch" = amd64 ] && [ "${FAKE_UNI_STALE_TAG:-}" = "$tag" ] && d="$(image amd64 9)"
          entries+=("$d|$arch|linux")
          [ "${FAKE_UNI_EXTRA_ARCH:-}" = "$arch" ] && entries+=("$(image "$arch" 8)|$arch|linux")
        done
        index "${entries[@]}"
        exit 0 ;;
    esac
    tag="${ref##*:}"
    digest="$(tag_image "$arch" "$tag")"
    if [ "${FAKE_DROP_ARCH:-}" = "$arch" ] && { [ -z "${FAKE_DROP_TAG:-}" ] || [ "$FAKE_DROP_TAG" = "$tag" ]; }; then
      index "$attestation|unknown|unknown"
    elif [ "${FAKE_DOUBLE_ARCH:-}" = "$arch" ]; then
      index "$digest|$arch|linux" "$digest|$arch|linux" "$attestation|unknown|unknown"
    else
      index "$digest|$arch|linux" "$attestation|unknown|unknown"
    fi
    ;;
  "buildx imagetools")
    count_file="${log}.imagetools"
    n=$(( $(cat "$count_file" 2>/dev/null || echo 0) + 1 ))
    echo "$n" > "$count_file"
    if [ "$n" -le "${FAKE_FAIL_FIRST:-0}" ]; then
      echo "fake docker: error mounting blob (attempt $n)" >&2
      exit 1
    fi
    ;;
  "manifest create"|"manifest push") ;;
  *)
    echo "fake docker: unexpected call: $*" >&2
    exit 2 ;;
esac
"""

# A fake sleep that records its argument and returns at once, so the retry
# pauses cost no test time but stay observable.
FAKE_SLEEP = r"""#!/usr/bin/env bash
printf 'sleep %s\n' "$*" >> "${FAKE_LOG:?}"
"""

# Both legs of the run published nothing: every tag is read by name.
BY_NAME = {
    "CTX_IMAGE_EXISTS_AMD64": "true", "CTX_SIGNED_DIGEST_AMD64": "",
    "CTX_IMAGE_EXISTS_ARM64": "true", "CTX_SIGNED_DIGEST_ARM64": "",
    "FAKE_BYNAME_ARCHS": "amd64 arm64",
}


def indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def run_block(text: str, step_name: str) -> str:
    """Return the named step's run: | block, dedented, blank lines kept."""
    lines = text.splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip().startswith(step_name))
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
        raise AssertionError(f"step {step_name!r} has no 'run: |' block")
    body = []
    for line in lines[run_at + 1:]:
        if line.strip() and indent_of(line) <= key_indent:
            break
        body.append(line)
    while body and not body[-1].strip():
        body.pop()
    block_indent = min(indent_of(l) for l in body if l.strip())
    return "\n".join(l[block_indent:] for l in body) + "\n"


class MultiarchManifestStepsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        text = WORKFLOW.read_text(encoding="utf-8")
        cls.create = run_block(text, CREATE_STEP)
        cls.verify = run_block(text, VERIFY_STEP)

    def run_step(self, script: str, **knobs: str) -> tuple[subprocess.CompletedProcess, list[str]]:
        with tempfile.TemporaryDirectory() as tmp:
            fakebin = pathlib.Path(tmp) / "bin"
            fakebin.mkdir()
            for name, body in (("docker", FAKE_DOCKER), ("sleep", FAKE_SLEEP)):
                (fakebin / name).write_text(body, encoding="utf-8")
                (fakebin / name).chmod(0o755)
            log = pathlib.Path(tmp) / "calls.log"
            log.touch()
            env = {
                "PATH": os.pathsep.join([str(fakebin), os.environ.get("PATH", "")]),
                "HOME": os.environ.get("HOME", tmp),
                "FAKE_LOG": str(log),
                "FAKE_RUN_INDEX_AMD64": RUN_INDEX["amd64"],
                "FAKE_RUN_INDEX_ARM64": RUN_INDEX["arm64"],
                "CTX_IMAGE_BASE_NAME": IMAGE,
                "CTX_VERSION": "v1.2.3",
                "CTX_REPOSITORY": REPOSITORY,
                "CTX_HAS_VERSION_TAGS": "true",
                "CTX_MAJOR_TAG": "v1",
                "CTX_MINOR_TAG": "v1.2",
                "CTX_REGISTRY": REGISTRY,
                "CTX_IMAGE_EXISTS_AMD64": "false",
                "CTX_IMAGE_EXISTS_ARM64": "false",
                "CTX_SIGNED_DIGEST_AMD64": RUN_INDEX["amd64"],
                "CTX_SIGNED_DIGEST_ARM64": RUN_INDEX["arm64"],
            }
            env.update(knobs)
            # bash -e, as GitHub runs a run: block with the default shell.
            proc = subprocess.run(
                ["bash", "-e", "-c", script], cwd=REPO, env=env,
                capture_output=True, text=True, errors="replace", timeout=60,
            )
            return proc, log.read_text(encoding="utf-8").splitlines()

    @staticmethod
    def writes(calls: list[str]) -> list[str]:
        return [c for c in calls if c.startswith("buildx imagetools create")]

    @staticmethod
    def write(tag: str, amd64: str, arm64: str) -> str:
        return (
            f"buildx imagetools create -t {UNIVERSAL}:{tag} "
            f"{IMAGES['amd64']}@{amd64} {IMAGES['arm64']}@{arm64}"
        )

    def run_write(self, tag: str) -> str:
        return self.write(tag, run_image("amd64"), run_image("arm64"))

    def assert_fails_without_writes(self, proc, calls, *needles: str) -> None:
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertIn("::error::", out)
        for needle in needles:
            self.assertIn(needle, out)
        self.assertEqual(self.writes(calls), [], out)
        self.assertNotIn("[OK] Multi-arch manifests created successfully", out)

    def assert_verify_fails(self, proc, *needles: str) -> None:
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertIn("::error::", out)
        for needle in needles:
            self.assertIn(needle, out)

    # -- Create multi-arch manifests -------------------------------------

    def test_blocks_have_no_unexpanded_expression(self) -> None:
        self.assertNotIn("${{", self.create)
        self.assertNotIn("${{", self.verify)

    def test_every_universal_tag_is_written_from_this_runs_signed_images(self) -> None:
        proc, calls = self.run_step(self.create)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertEqual(self.writes(calls), [self.run_write(t) for t in TAGS], out)
        # The image is read from the signed index by digest.
        for arch in ("amd64", "arm64"):
            self.assertIn(f"manifest inspect {IMAGES[arch]}@{RUN_INDEX[arch]}", calls)

    def test_docker_manifest_create_and_push_are_never_used(self) -> None:
        proc, calls = self.run_step(self.create)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        old = [c for c in calls if c.startswith(("manifest create", "manifest push"))]
        self.assertEqual(old, [], calls)

    def test_a_refused_write_is_retried_and_succeeds(self) -> None:
        proc, calls = self.run_step(self.create, FAKE_FAIL_FIRST="2")
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        expected = [self.run_write("v1.2.3")] * 3 + [self.run_write(t) for t in TAGS[1:]]
        self.assertEqual(self.writes(calls), expected, out)
        self.assertEqual([c for c in calls if c.startswith("sleep")], ["sleep 10", "sleep 20"], calls)

    def test_three_refused_writes_fail_the_step_and_stop(self) -> None:
        proc, calls = self.run_step(self.create, FAKE_FAIL_FIRST="99")
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertEqual(self.writes(calls), [self.run_write("v1.2.3")] * 3, out)
        self.assertIn("::error::", out)
        self.assertIn(f"{UNIVERSAL}:v1.2.3", out)
        self.assertNotIn("[OK] Multi-arch manifests created successfully", out)
        # No pause after the last attempt: it would only delay the failure.
        self.assertEqual([c for c in calls if c.startswith("sleep")], ["sleep 10", "sleep 20"], calls)

    # Both with this run's images (where the superseded check also trips) and
    # for legs read by name (where the digest format check is the only guard).
    def test_a_missing_architecture_fails_before_any_write(self) -> None:
        for mode, knobs in (("signed", {}), ("by name", BY_NAME)):
            for arch in ("amd64", "arm64"):
                with self.subTest(mode=mode, arch=arch):
                    proc, calls = self.run_step(self.create, FAKE_DROP_ARCH=arch, **knobs)
                    self.assert_fails_without_writes(proc, calls, f"linux/{arch}")

    # Every tag is resolved and checked before the first write, so a gap in
    # the LAST tag still leaves every universal tag where it was.
    def test_a_missing_image_on_a_later_tag_fails_before_any_write(self) -> None:
        proc, calls = self.run_step(self.create, FAKE_DROP_ARCH="arm64", FAKE_DROP_TAG="v1.2")
        self.assert_fails_without_writes(proc, calls, f"{IMAGES['arm64']}:v1.2")

    def test_a_doubled_architecture_fails_before_any_write(self) -> None:
        proc, calls = self.run_step(self.create, FAKE_DOUBLE_ARCH="arm64")
        self.assert_fails_without_writes(proc, calls)

    def test_without_version_tags_only_version_and_latest_are_written(self) -> None:
        proc, calls = self.run_step(self.create, CTX_HAS_VERSION_TAGS="false")
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertEqual(self.writes(calls), [self.run_write(t) for t in ("v1.2.3", "latest")], out)

    # A newer run of the same image has moved a per-arch tag since this run
    # tagged it: that run owns the universal tags, so this one writes none.
    def test_a_superseded_per_arch_tag_fails_before_any_write(self) -> None:
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                proc, calls = self.run_step(
                    self.create, FAKE_MOVED_TAG="latest", FAKE_MOVED_ARCH=arch
                )
                self.assert_fails_without_writes(
                    proc, calls, f"{IMAGES[arch]}:latest", "newer publish"
                )

    def test_a_missing_or_malformed_signed_digest_fails_before_any_write(self) -> None:
        for arch in ("AMD64", "ARM64"):
            for digest in ("", "sha256:" + "c" * 63, "latest"):
                with self.subTest(arch=arch, digest=digest):
                    proc, calls = self.run_step(self.create, **{f"CTX_SIGNED_DIGEST_{arch}": digest})
                    self.assert_fails_without_writes(proc, calls, f"linux/{arch.lower()}")

    def test_an_unexpected_image_exists_value_fails_before_any_write(self) -> None:
        for arch in ("AMD64", "ARM64"):
            for value in ("", "yes", "False"):
                with self.subTest(arch=arch, value=value):
                    proc, calls = self.run_step(self.create, **{f"CTX_IMAGE_EXISTS_{arch}": value})
                    self.assert_fails_without_writes(proc, calls, "image-exists")

    def test_a_signed_index_without_the_architecture_fails_before_any_write(self) -> None:
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                proc, calls = self.run_step(self.create, FAKE_SIGNED_DROP_ARCH=arch)
                self.assert_fails_without_writes(proc, calls, f"{IMAGES[arch]}@{RUN_INDEX[arch]}")

    # image-exists true: the run pushed and signed nothing, so each universal
    # tag comes from the per-arch tag of the SAME name, as before; there is
    # no image of this run to hold the per-arch tags to.
    def test_a_leg_that_published_nothing_reads_its_tags_by_name(self) -> None:
        proc, calls = self.run_step(self.create, **BY_NAME)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertEqual(
            self.writes(calls),
            [self.write(t, by_name_image("amd64", t), by_name_image("arm64", t)) for t in TAGS],
            out,
        )
        self.assertFalse([c for c in calls if "@sha256:" in c and c.startswith("manifest inspect")], calls)

    def test_a_mixed_run_pins_the_signed_leg_and_reads_the_other_by_name(self) -> None:
        proc, calls = self.run_step(
            self.create,
            CTX_IMAGE_EXISTS_ARM64="true", CTX_SIGNED_DIGEST_ARM64="", FAKE_BYNAME_ARCHS="arm64",
        )
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        self.assertEqual(
            self.writes(calls),
            [self.write(t, run_image("amd64"), by_name_image("arm64", t)) for t in TAGS],
            out,
        )

    # -- Verify multi-arch manifests -------------------------------------

    def test_verify_passes_when_every_tag_lists_this_runs_images(self) -> None:
        proc, calls = self.run_step(self.verify)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        for tag in TAGS:
            self.assertIn(f"manifest inspect {UNIVERSAL}:{tag}", calls)
        for arch in ("amd64", "arm64"):
            self.assertIn(f"manifest inspect {IMAGES[arch]}@{RUN_INDEX[arch]}", calls)

    def test_verify_fails_when_a_universal_digest_differs(self) -> None:
        other = image("amd64", "5")
        for knob in ("FAKE_UNI_AMD64", "FAKE_UNI_ARM64"):
            with self.subTest(knob=knob):
                proc, _ = self.run_step(self.verify, **{knob: other})
                self.assert_verify_fails(proc, other)

    # The 2026-12-31 shape: every tag fine except :latest.
    def test_verify_fails_when_only_latest_is_stale(self) -> None:
        proc, _ = self.run_step(self.verify, FAKE_UNI_STALE_TAG="latest")
        self.assert_verify_fails(proc, f"{UNIVERSAL}:latest linux/amd64")

    def test_verify_fails_when_the_universal_tag_lacks_one_architecture(self) -> None:
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                proc, _ = self.run_step(self.verify, FAKE_UNI_DROP_ARCH=arch)
                self.assert_verify_fails(proc, f"linux/{arch}")

    # Two empty answers are equal, but no image on either side is not a match.
    def test_verify_fails_when_neither_side_lists_the_architecture(self) -> None:
        proc, _ = self.run_step(
            self.verify, FAKE_DROP_ARCH="arm64", FAKE_UNI_DROP_ARCH="arm64", **BY_NAME
        )
        self.assert_verify_fails(proc)

    def test_verify_fails_on_an_extra_entry_for_an_architecture(self) -> None:
        proc, _ = self.run_step(self.verify, FAKE_UNI_EXTRA_ARCH="arm64")
        self.assert_verify_fails(proc, "linux/arm64")

    def test_verify_without_version_tags_checks_version_and_latest(self) -> None:
        proc, calls = self.run_step(self.verify, CTX_HAS_VERSION_TAGS="false")
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        checked = sorted({c.split(":")[-1] for c in calls if c.startswith(f"manifest inspect {UNIVERSAL}:")})
        self.assertEqual(checked, ["latest", "v1.2.3"], calls)

    # What counts is that the universal tag lists THIS run's image, not where
    # the per-arch tag points by now.
    def test_verify_checks_this_runs_image_not_the_per_arch_tag(self) -> None:
        proc, _ = self.run_step(self.verify, FAKE_MOVED_TAG="latest", FAKE_UNI_IGNORE_MOVED="1")
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)

    def test_verify_by_name_fails_when_a_tag_points_at_another_tags_image(self) -> None:
        # Universal :v1.2.3 listing the per-arch :latest image is stale.
        proc, _ = self.run_step(self.verify, FAKE_UNI_AMD64=by_name_image("amd64", "latest"), **BY_NAME)
        self.assert_verify_fails(proc, f"{UNIVERSAL}:v1.2.3 linux/amd64")

    def test_verify_by_name_passes_when_every_tag_matches_its_per_arch_tag(self) -> None:
        proc, calls = self.run_step(self.verify, **BY_NAME)
        out = proc.stdout + proc.stderr
        self.assertEqual(proc.returncode, 0, out)
        for tag in TAGS:
            for arch in ("amd64", "arm64"):
                self.assertIn(f"manifest inspect {IMAGES[arch]}:{tag}", calls)

    def test_verify_fails_on_an_unexpected_image_exists_value(self) -> None:
        for value in ("", "yes"):
            with self.subTest(value=value):
                proc, _ = self.run_step(self.verify, CTX_IMAGE_EXISTS_AMD64=value)
                self.assert_verify_fails(proc, "linux/amd64")

    def test_verify_fails_when_the_signed_digest_is_missing(self) -> None:
        proc, _ = self.run_step(self.verify, CTX_SIGNED_DIGEST_ARM64="")
        self.assert_verify_fails(proc, "linux/arm64")


if __name__ == "__main__":
    unittest.main()
