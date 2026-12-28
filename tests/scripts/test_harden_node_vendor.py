"""Tests for the tarball integrity check in scripts/harden-node-vendor.js.

The script downloads a replacement for a vendored npm dependency only when the
copy npm ships is below its fix floor. That download must be checked against
the registry's dist.integrity (Subresource Integrity, sha512) BEFORE it is
unpacked, and a mismatch or a missing integrity value must abort the build.

The tests run the real script end to end with node, against a fixture npm tree:
  - node_modules/brace-expansion at 5.0.10 (below its 5.0.11 floor, so fetched)
  - node_modules/ip-address at 10.7.4 (above its floor, so untouched)
  - node_modules/semver, a minimal stand-in for npm's vendored semver
No network is used: a preloaded stub replaces https.get, serves the fixture
registry metadata and tarball from local files, and throws on any other URL.

Requires node on PATH. The test fails (it does not skip) when node is absent,
because a skipped security test reads as a passing one.

Run: python3 -m unittest discover -s tests/scripts -v
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import pathlib
import shutil
import subprocess
import tarfile
import tempfile
import unittest

SCRIPT = (
    pathlib.Path(__file__).resolve().parents[2] / "scripts" / "harden-node-vendor.js"
)

META_URL = "https://registry.npmjs.org/brace-expansion"
TARBALL_URL = "https://registry.npmjs.org/brace-expansion/-/brace-expansion-5.0.11.tgz"

# Minimal semver stand-in: plain x.y.z versions and caret ranges only, which is
# all the fixture uses.
SEMVER_STUB = r"""
'use strict';
const p = (v) => v.split('.').map(Number);
const cmp = (a, b) => {
  const x = p(a), y = p(b);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
};
module.exports = {
  gte: (a, b) => cmp(a, b) >= 0,
  gt: (a, b) => cmp(a, b) > 0,
  rcompare: (a, b) => cmp(b, a),
  satisfies: (v, r) => {
    if (!r.startsWith('^')) return v === r;
    const base = r.slice(1);
    return cmp(v, base) >= 0 && p(v)[0] === p(base)[0];
  },
};
"""

# Replaces https.get. ROUTES maps a URL to a local file; any other URL throws,
# so the script under test can never reach the network.
HTTPS_STUB = r"""
'use strict';
const https = require('https');
const fs = require('fs');
const { PassThrough } = require('stream');
const { EventEmitter } = require('events');
const routes = JSON.parse(fs.readFileSync(process.env.HARDEN_TEST_ROUTES, 'utf8'));
https.get = function stubGet(url, opts, cb) {
  if (typeof opts === 'function') cb = opts;
  const u = String(url);
  if (!Object.prototype.hasOwnProperty.call(routes, u)) {
    throw new Error('test stub: unexpected network request to ' + u);
  }
  const res = new PassThrough();
  res.statusCode = 200;
  res.headers = {};
  const req = new EventEmitter();
  process.nextTick(() => {
    cb(res);
    res.end(fs.readFileSync(routes[u]));
  });
  return req;
};
"""


def sri_sha512(data: bytes) -> str:
    """Return the SRI string npm's registry publishes for these bytes."""
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


def make_tgz(version: str, marker: str) -> bytes:
    """Build an npm-style tarball (package/ prefix) for brace-expansion."""
    buf = io.BytesIO()
    files = {
        "package/package.json": json.dumps(
            {"name": "brace-expansion", "version": version}
        ).encode(),
        "package/index.js": f"module.exports = {json.dumps(marker)};\n".encode(),
    }
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class HardenNodeVendorIntegrityTest(unittest.TestCase):
    def setUp(self):
        self.node = shutil.which("node")
        if self.node is None:
            self.fail("node is not on PATH; this security test must not be skipped")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.npm_root = root / "npm"
        modules = self.npm_root / "node_modules"
        (self.npm_root).mkdir()
        (self.npm_root / "package.json").write_text(
            json.dumps(
                {
                    "name": "npm",
                    "dependencies": {
                        "brace-expansion": "^5.0.0",
                        "ip-address": "^10.0.0",
                    },
                }
            )
        )
        for name, version in (("brace-expansion", "5.0.10"), ("ip-address", "10.7.4")):
            (modules / name).mkdir(parents=True)
            (modules / name / "package.json").write_text(
                json.dumps({"name": name, "version": version})
            )
        (modules / "brace-expansion" / "index.js").write_text("module.exports = 'old';\n")
        (modules / "semver").mkdir()
        (modules / "semver" / "index.js").write_text(SEMVER_STUB)
        self.stub = root / "https-stub.js"
        self.stub.write_text(HTTPS_STUB)
        self.meta = root / "meta.json"
        self.tgz = root / "pkg.tgz"
        self.routes = root / "routes.json"
        self.routes.write_text(
            json.dumps({META_URL: str(self.meta), TARBALL_URL: str(self.tgz)})
        )
        # A recording stand-in for tar, first on PATH. The refusal tests check
        # the end state only (vendored copy untouched, no temp dir left), and
        # the script cleans up after itself, so a build that unpacked the
        # tarball BEFORE checking its integrity would still pass them. The log
        # proves the order: no tar call at all on a refusal, exactly one on an
        # install. It then runs the real tar, so the install still unpacks.
        real_tar = shutil.which("tar", path="/usr/bin:/bin")
        if real_tar is None:
            self.fail("tar is not in /usr/bin or /bin; the install test needs it")
        self.fake_bin = root / "fake-bin"
        self.fake_bin.mkdir()
        self.tar_log = root / "tar-calls.log"
        fake_tar = self.fake_bin / "tar"
        fake_tar.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$*\" >> '{self.tar_log}'\n"
            f"exec '{real_tar}' \"$@\"\n"
        )
        fake_tar.chmod(0o755)

    def tar_calls(self) -> list[str]:
        """Return one line per tar invocation; no log means tar never ran."""
        if not self.tar_log.exists():
            return []
        return self.tar_log.read_text().splitlines()

    def serve(self, tarball: bytes, integrity: str | None) -> None:
        dist = {"tarball": TARBALL_URL}
        if integrity is not None:
            dist["integrity"] = integrity
        self.meta.write_text(json.dumps({"versions": {"5.0.11": {"dist": dist}}}))
        self.tgz.write_bytes(tarball)

    def run_script(self) -> subprocess.CompletedProcess:
        return subprocess.run(
            [self.node, "--require", str(self.stub), str(SCRIPT), str(self.npm_root)],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
            env={
                "HARDEN_TEST_ROUTES": str(self.routes),
                "PATH": f"{self.fake_bin}:/usr/bin:/bin",
            },
        )

    def vendored(self) -> tuple[str, str]:
        d = self.npm_root / "node_modules" / "brace-expansion"
        version = json.loads((d / "package.json").read_text())["version"]
        return version, (d / "index.js").read_text()

    def assert_refused_untouched(self, proc: subprocess.CompletedProcess) -> None:
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("integrity", proc.stderr)
        self.assertEqual(self.vendored(), ("5.0.10", "module.exports = 'old';\n"))
        leftovers = list((self.npm_root / "node_modules").glob("*.harden.tmp"))
        self.assertEqual(leftovers, [])
        # Refused BEFORE unpacking: tar never saw the unverified bytes.
        self.assertEqual(self.tar_calls(), [])

    def test_tarball_not_matching_integrity_is_refused(self):
        good = make_tgz("5.0.11", "good")
        evil = make_tgz("5.0.11", "evil")
        self.serve(evil, sri_sha512(good))
        self.assert_refused_untouched(self.run_script())

    def test_missing_integrity_is_refused(self):
        self.serve(make_tgz("5.0.11", "good"), None)
        self.assert_refused_untouched(self.run_script())

    def test_integrity_without_sha512_is_refused(self):
        good = make_tgz("5.0.11", "good")
        sha1 = "sha1-" + base64.b64encode(hashlib.sha1(good, usedforsecurity=False).digest()).decode()
        self.serve(good, sha1)
        self.assert_refused_untouched(self.run_script())

    def test_tarball_matching_integrity_is_installed(self):
        good = make_tgz("5.0.11", "good")
        self.serve(good, "sha256-ignored " + sri_sha512(good))
        self.assert_installed(self.run_script())

    def assert_installed(self, proc: subprocess.CompletedProcess) -> None:
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(self.vendored(), ("5.0.11", 'module.exports = "good";\n'))
        # Exactly one unpack, of the verified tarball.
        self.assertEqual(len(self.tar_calls()), 1, self.tar_calls())

    # The cases below pin the shape of the sha512 check, which no other test
    # covers: an empty or short digest must not pass as "nothing to compare",
    # and several sha512 entries follow the SRI rule npm's ssri uses (the
    # tarball is accepted when ANY sha512 entry matches, never when none does).

    def test_empty_sha512_body_is_refused(self):
        # "sha512-" decodes to zero bytes; it must fail closed, not match.
        self.serve(make_tgz("5.0.11", "good"), "sha512-")
        self.assert_refused_untouched(self.run_script())

    def test_truncated_sha512_is_refused(self):
        # A prefix of the right digest (32 of 64 bytes) is the strongest
        # truncation: a check that compared only the shorter length would pass.
        good = make_tgz("5.0.11", "good")
        half = hashlib.sha512(good).digest()[:32]
        self.serve(good, "sha512-" + base64.b64encode(half).decode())
        self.assert_refused_untouched(self.run_script())

    def test_two_wrong_sha512_entries_are_refused(self):
        # More entries must not mean more lenient: none matches, so refuse.
        good = make_tgz("5.0.11", "good")
        wrong1 = sri_sha512(make_tgz("5.0.11", "evil-1"))
        wrong2 = sri_sha512(make_tgz("5.0.11", "evil-2"))
        self.serve(good, f"{wrong1} {wrong2}")
        self.assert_refused_untouched(self.run_script())

    def test_wrong_then_right_sha512_entries_install(self):
        # SRI any-match, as npm's ssri does: one matching sha512 entry is
        # enough even when an earlier one does not match.
        good = make_tgz("5.0.11", "good")
        wrong = sri_sha512(make_tgz("5.0.11", "evil"))
        self.serve(good, f"{wrong} {sri_sha512(good)}")
        self.assert_installed(self.run_script())

    def test_sha512_with_option_suffix_installs(self):
        # SRI allows "?<options>" after the digest; it is not part of the hash.
        good = make_tgz("5.0.11", "good")
        self.serve(good, sri_sha512(good) + "?opt")
        self.assert_installed(self.run_script())

    def test_tarball_of_another_version_is_refused(self):
        # The integrity matches the bytes served, but the unpacked package is
        # 5.0.12 where the metadata promised 5.0.11: the post-unpack version
        # check must refuse it and leave the vendored copy untouched.
        other = make_tgz("5.0.12", "other-version")
        self.serve(other, sri_sha512(other))
        proc = self.run_script()
        self.assertNotEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("downloaded 5.0.12, expected 5.0.11", proc.stderr)
        self.assertEqual(self.vendored(), ("5.0.10", "module.exports = 'old';\n"))
        leftovers = list((self.npm_root / "node_modules").glob("*.harden.tmp"))
        self.assertEqual(leftovers, [])


if __name__ == "__main__":
    unittest.main()
