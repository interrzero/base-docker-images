
# i0 Hardened Base Docker Images

This repository contains Dockerfiles and releases of hardened i0 Base Docker Images.

[![Publish Base Docker images](https://github.com/interrzero/base-docker-images/actions/workflows/publish-base-images.yml/badge.svg)](https://github.com/interrzero/base-docker-images/actions/workflows/publish-base-images.yml) [![Repository Release Date](https://img.shields.io/github/release-date/interrzero/base-docker-images?label=Repository%20Release%20Date&style=for-the-badge&logo=calendar)](https://github.com/interrzero/base-docker-images/releases/latest)

![Many Dockerfiles](dockerfiledotfinaldotv2dotfinallyfinal-v0-l7sfec8j2v5e1.png.webp)

## WiP

This repository is a work in progress, but the produced images are considered stable, unless otherwise noted below.

## Available Images

[![FIPS 140-3 Base](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/fips-140-3/*&label=fips-140-3&style=for-the-badge&logo=lock&color=0B7285)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Ffips-140-3)

[![FIPS Base (retired)](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/fips-base/*&label=fips-base%20%28retired%29&style=for-the-badge&logo=lock&color=red)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Ffips-base)

[![Go 1.25 Base](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/go-1.25-base/*&label=go-1.25-base&style=for-the-badge&logo=go&color=00ADD8)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fgo-1.25-base)

[![Nginx Base](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/nginx-base/*&label=nginx-base&style=for-the-badge&logo=nginx&color=009639)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fnginx-base)

[![Node.js 24 Base](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/nodejs-24-base/*&label=nodejs-24-base&style=for-the-badge&logo=nodedotjs&color=339933)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fnodejs-24-base)

[![Node.js 26 Base](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/nodejs-26-base/*&label=nodejs-26-base&style=for-the-badge&logo=nodedotjs&color=339933)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fnodejs-26-base)

[![OpenJDK 17 Base](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/openjdk-17-base/*&label=openjdk-17-base&style=for-the-badge&logo=openjdk&color=ED8B00)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fopenjdk-17-base)

[![Python 3.13 Base](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/python-3.13-base/*&label=python-3.13-base&style=for-the-badge&logo=python&color=3776AB)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fpython-3.13-base)

[![Python 3.14 Base](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/python-3.14-base/*&label=python-3.14-base&style=for-the-badge&logo=python&color=3776AB)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fpython-3.14-base)

[![Wolfi Base](https://img.shields.io/github/v/tag/interrzero/base-docker-images?filter=release/wolfi-base/*&label=wolfi-base&style=for-the-badge&logo=linux&color=FCC624)](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fwolfi-base)

### Latest linux/amd64 Releases

* [fips-140-3-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Ffips-140-3-linux-amd64)
* [fips-base-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Ffips-base-linux-amd64) (retired December 2026, no longer patched)
* [go-1.25-base-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fgo-1.25-base-linux-amd64)
* [nginx-base-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fnginx-base-linux-amd64)
* [nodejs-24-base-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fnodejs-24-base-linux-amd64)
* [nodejs-26-base-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fnodejs-26-base-linux-amd64)
* [openjdk-17-base-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fopenjdk-17-base-linux-amd64)
* [python-3.13-base-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fpython-3.13-base-linux-amd64)
* [python-3.14-base-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fpython-3.14-base-linux-amd64)
* [wolfi-base-linux-amd64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fwolfi-base-linux-amd64)

### Latest linux/arm64 Releases

* [fips-140-3-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Ffips-140-3-linux-arm64)
* [fips-base-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Ffips-base-linux-arm64) (retired December 2026, no longer patched)
* [go-1.25-base-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fgo-1.25-base-linux-arm64)
* [nginx-base-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fnginx-base-linux-arm64)
* [nodejs-24-base-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fnodejs-24-base-linux-arm64)
* [nodejs-26-base-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fnodejs-26-base-linux-arm64)
* [openjdk-17-base-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fopenjdk-17-base-linux-arm64)
* [python-3.13-base-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fpython-3.13-base-linux-arm64)
* [python-3.14-base-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fpython-3.14-base-linux-arm64)
* [wolfi-base-linux-arm64](https://github.com/interrzero/base-docker-images/pkgs/container/base-docker-images%2Fwolfi-base-linux-arm64)

## Node 24 retirement (nodejs-24-base)

**nodejs-24-base will be retired: the last build is on 2027-01-14 (UTC), and
there are no new builds from 2027-01-15 00:00 UTC.** Existing tags stay in the
registry, but after that they will not receive any further fix. If your image
starts `FROM` nodejs-24-base (any tag, either architecture), move it before
2027-01-15 using one of the two fixes below. On 2027-01-14 (UTC) the
nodejs-24-base Dockerfile is renamed to `deprecated.Dockerfile.nodejs-24-base`
and its 15 exceptions are removed.

### Status

nodejs-24-base ships Node.js 24.22.3-r2, the newest nodejs-24 package in the
public Chainguard/Wolfi feed. That feed has not published Node.js 24.24.0, the
December 2026 Node.js security release, so the image still carries the 15 CVEs
that release fixes:

* HIGH: CVE-2026-143941, CVE-2026-143942, CVE-2026-143943, CVE-2026-143948
* MEDIUM: CVE-2026-143884, CVE-2026-143936, CVE-2026-143937, CVE-2026-143938,
  CVE-2026-143940, CVE-2026-143947, CVE-2026-143949, CVE-2026-144275,
  CVE-2026-144276, CVE-2026-144277, CVE-2026-144283

This repository's scan gate carries time-limited exceptions for exactly these
15 ids, for the `nodejs-24` package only (see
[Current published exceptions](#current-published-exceptions) and
[`.trivyignore.yaml`](.trivyignore.yaml)). They end at 2027-01-15 00:00 UTC,
together with the image, and will not be renewed. Those exceptions apply to
this repository's publish gate only: your own scanner still reports the 15 CVEs
in any image built on nodejs-24-base.

### Fix 1 (recommended): move to Node.js 26

nodejs-26-base is published (first release `release/nodejs-26-base/v0.0.1`,
linux/amd64 and linux/arm64). It runs as `nobody`, like nodejs-24-base, so in
most images the move is a one-line change:

```dockerfile
FROM ghcr.io/interrzero/base-docker-images/nodejs-26-base:latest
```

Tag guidance is in
[Recommended Version Pinning](#recommended-version-pinning).

Alternative, if you need a different package set: build on wolfi-base and
install Node.js 26 from the Wolfi feed yourself:

```dockerfile
FROM ghcr.io/interrzero/base-docker-images/wolfi-base:latest
# wolfi-base runs as nonroot; apk needs root.
USER root
RUN apk add --no-cache --upgrade "nodejs-26>=26.15.0-r0" && \
    node --version
# npm and yarn are separate packages. Add them only if the image needs them,
# for example in a build stage:
# RUN apk add --no-cache --upgrade npm
USER nonroot
```

Note that wolfi-base runs as `nonroot`, while nodejs-24-base and
nodejs-26-base run as `nobody`; adjust file ownership in your image if it
depends on the user.

Node.js 26 is a new major version. Rebuild native modules against it, and run
your application's full test suite on Node.js 26 before you ship.

### Fix 2 (interim, until you can move): the upstream Node.js 24.24.0 binary on wolfi-base

If you cannot move to Node.js 26 before 2027-01-15, you can run the official
Node.js 24.24.0 linux binary from nodejs.org on wolfi-base instead of
nodejs-24-base. Download and verify it in a discarded stage, then copy only
`bin/node` into an image built on wolfi-base:

```dockerfile
# The Node.js version, shared by both stages below.
ARG NODE_VERSION=24.24.0

# Fetch stage (discarded): downloads and verifies the upstream binary.
FROM ghcr.io/interrzero/base-docker-images/wolfi-base:latest AS node-upstream
USER root
ARG TARGETARCH
ARG NODE_VERSION
# Pin the expected SHA-256 of each tarball. Copy the values for
# node-v${NODE_VERSION}-linux-x64.tar.xz and node-v${NODE_VERSION}-linux-arm64.tar.xz
# from https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt after verifying
# its signature (see "Check the keyring and the pins yourself" below).
ARG NODE_SHA256_AMD64=<sha256 from SHASUMS256.txt>
ARG NODE_SHA256_ARM64=<sha256 from SHASUMS256.txt>
# The Node.js release signing keys: gpg-only-active-keys/pubring.kbx from
# https://github.com/nodejs/release-keys, saved as nodejs-release-keys.kbx in
# the build context, next to this Dockerfile.
COPY nodejs-release-keys.kbx /tmp/nodejs-release-keys.kbx
# Download and verification tools for this stage only (libstdc++ lets the
# version check below run the binary); none of them reaches the final image.
RUN apk add --no-cache curl gpgv xz libstdc++
WORKDIR /tmp
RUN set -eu; \
    case "${TARGETARCH}" in \
      amd64) node_arch=x64; sha="${NODE_SHA256_AMD64}" ;; \
      arm64) node_arch=arm64; sha="${NODE_SHA256_ARM64}" ;; \
      *) echo "ERROR: no Node.js pin for architecture ${TARGETARCH}"; exit 1 ;; \
    esac; \
    name="node-v${NODE_VERSION}-linux-${node_arch}"; \
    for f in SHASUMS256.txt SHASUMS256.txt.sig "${name}.tar.xz"; do \
      curl --proto '=https' --tlsv1.3 --curves X25519MLKEM768 -fsS -o "${f}" \
        "https://nodejs.org/dist/v${NODE_VERSION}/${f}"; \
    done; \
    gpgv --keyring /tmp/nodejs-release-keys.kbx SHASUMS256.txt.sig SHASUMS256.txt; \
    awk -v f="${name}.tar.xz" '$2 == f' SHASUMS256.txt | sha256sum -c -; \
    echo "${sha}  ${name}.tar.xz" | sha256sum -c -; \
    mkdir -p /opt/node/bin; \
    tar -xJf "${name}.tar.xz" -C /opt/node/bin --strip-components=2 "${name}/bin/node"; \
    test "$(/opt/node/bin/node --version)" = "v${NODE_VERSION}"

FROM ghcr.io/interrzero/base-docker-images/wolfi-base:latest
ARG NODE_VERSION
USER root
# The upstream binary links against libstdc++; wolfi-base does not ship it.
RUN apk add --no-cache libstdc++
COPY --from=node-upstream --chown=0:0 /opt/node/bin/node /usr/local/bin/node
RUN ln -sf /usr/local/bin/node /usr/bin/node && \
    test "$(node --version)" = "v${NODE_VERSION}" && \
    apk info >/dev/null && \
    if apk info -e nodejs-24 >/dev/null 2>&1; then \
      echo "ERROR: nodejs-24 is installed"; exit 1; fi
USER nonroot
```

How it works:

* `NODE_VERSION` is declared once, before the first `FROM`, and re-declared in
  both stages, so the download and both version checks use the same value.
* `TARGETARCH` is set by BuildKit (`docker buildx build`, or `docker build` with
  BuildKit enabled); an architecture with no pin fails the build.
* `gpgv` checks `SHASUMS256.txt` against the Node.js release keys, the one line
  that names exactly the tarball is checked against the download, and the
  SHA-256 pinned in the Dockerfile is checked as well, so a changed release file
  fails the build even if it is validly signed.
* Only `bin/node` is copied. The tarball's own npm, npx and corepack are not.
* The final image is built on wolfi-base, not on nodejs-24-base. wolfi-base is
  maintained and rebuilt by this repository, so the OS layer keeps receiving
  fixes after nodejs-24-base is retired. Only libstdc++ is added for the binary.
* The final stage fails the build unless `node --version` prints
  `v${NODE_VERSION}` and no `nodejs-24` package is installed.
* The final image runs as `nonroot` (the wolfi-base user), not as `nobody` like
  nodejs-24-base; adjust file ownership in your image if it depends on the user.
* npm and yarn are not in the final image. Start the application with `node`,
  not with `npm start` or `yarn`.
* The final image has no `/tmp/versions.txt` from nodejs-24-base; any
  `/tmp/versions.txt` that comes with the base does not describe node. Use
  `node --version`.
* If you need npm to install dependencies, run `npm ci` in an earlier stage
  that has the distro Node.js and npm (for example one built on
  nodejs-24-base), and copy `node_modules` into the final image. That build
  stage still runs the distro Node.js 24.22.3 with the 15 CVEs; the exposure is
  at build time only, because nothing but `node_modules` reaches the final
  image.
* The download uses TLS 1.3 and does not follow redirects (no `-L`). A redirect
  response is saved as the file and then fails the signature or checksum check,
  so it is never trusted.

Check the keyring and the pins yourself. These values were verified on
2026-12-29 - verify them yourself, do not copy them blindly:

* `SHASUMS256.txt` for v24.24.0 was signed on 2026-12-09 by the Node.js release
  key with fingerprint `5BE8A3F6C8A5C01D106C0AD820B1A390B168D356`.
* `node-v24.24.0-linux-arm64.tar.xz`:
  `1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31`
* `node-v24.24.0-linux-x64.tar.xz`:
  `e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17`

The snippet keeps the two `ARG` pins as placeholders on purpose: fill them in
only after this check. Download `SHASUMS256.txt` and `SHASUMS256.txt.sig` from
https://nodejs.org/dist/v24.24.0/ and run:

```bash
gpgv --status-fd 1 --keyring ./nodejs-release-keys.kbx SHASUMS256.txt.sig SHASUMS256.txt
```

It must report a good signature, and its `VALIDSIG` line must name the
fingerprint above. Then compare the two tarball lines in `SHASUMS256.txt` with
the pins. Cross-check the fingerprints in your keyring against the release keys
listed in the Node.js project's README before you commit the keyring.

Trade-offs, stated plainly:

* **You own Node.js updates.** Nothing in this repository or the Wolfi feed
  will patch the upstream binary. When the next Node.js 24 security release
  ships, you update `NODE_VERSION` and both SHA-256 pins yourself, after the
  same signature check (the next release may be signed by a different release
  key).
* **The download is outside the distro's package signing.** Its integrity rests
  on the Node.js release signature and your pinned SHA-256, not on apk.
* **Scanners see less.** The upstream binary carries its own OpenSSL, ICU and
  other libraries compiled in; image scanners that read the apk database see
  neither them nor Node.js itself, so a future Node.js 24 CVE may not appear in
  your scan. Follow the Node.js security releases.
* **node uses its bundled OpenSSL.** The upstream binary uses the OpenSSL 3.5.x
  compiled into it, not the system OpenSSL of the image (the distro Node.js
  uses the system OpenSSL 4.0.x), so system OpenSSL updates no longer reach
  node; only a new Node.js release updates it.
* **Do not install the distro nodejs-24 package next to it.** The final stage
  fails the build if one is present; scanners would report the 15 CVEs against
  it.
* **Remove the upstream binary when you move to Node.js 26** (Fix 1). It is a
  bridge, not a destination.

## Supply Chain Security

All images are built with supply chain security features:

| Feature | Status | Description |
|---------|--------|-------------|
| **SLSA Provenance** | Level 2 | Full build provenance with `provenance: mode=max` |
| **SBOM** | Enabled | Software Bill of Materials attached to images |
| **Cosign Signing** | Enabled | Keyless signing via GitHub OIDC |
| **GitHub Attestations** | Enabled | Verifiable via `gh attestation verify` |

### Verify Image Signatures

> **Verify against the platform-specific tags**, not the multi-architecture one.
> Signatures and attestations are attached to `<image>-linux-amd64` and
> `<image>-linux-arm64` during the build. The multi-architecture tag
> (`<image>:latest`) is a manifest list assembled afterwards and carries neither,
> so verifying it fails even though the images it points to are properly signed:
>
> ```
> gh attestation verify oci://ghcr.io/.../wolfi-base:latest        -> HTTP 404
> gh attestation verify oci://ghcr.io/.../wolfi-base-linux-amd64:latest  -> verified
> ```
>
> Pull whichever tag suits you; the multi-architecture one is fine for that. Only
> the verification commands need the platform-specific reference.

Every example below uses a `-linux-amd64` tag for that reason. Substitute
`-linux-arm64` to verify the other architecture.

**Using cosign:**
```bash
cosign verify \
  --certificate-identity-regexp "https://github.com/interrzero/base-docker-images/.github/workflows/.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/interrzero/base-docker-images/wolfi-base-linux-amd64:latest
```

> **Verify with cosign 3.x.** Images are signed with cosign 3, whose Sigstore
> bundle format is not discoverable by cosign 2.x. A 2.x client reports
> `no signatures found` against a correctly signed image. Dual-format signing is
> not available: cosign 3 requires `--new-bundle-format` whenever a signing
> config is in use, which is the default for keyless signing.

**Using GitHub CLI:**
```bash
gh attestation verify oci://ghcr.io/interrzero/base-docker-images/wolfi-base-linux-amd64:latest \
  -R interrzero/base-docker-images
```

**Inspect SLSA Provenance:**
```bash
docker buildx imagetools inspect ghcr.io/interrzero/base-docker-images/wolfi-base-linux-amd64:latest \
  --format "{{json .Provenance}}"
```

## Hardening

Images are considered hardened when they do not contain **fixed** CVE vulnerabilities of the following severities: CRITICAL, HIGH, MEDIUM. They are based on [wolfi-base](<https://edu.chainguard.dev/open-source/wolfi/overview/>) from Chainguard. We use Renovate to automatically update each of these base images to the most recently published image ([`latest`](https://edu.chainguard.dev/chainguard/chainguard-images/reference/wolfi-base/tags_history/)).

### Current published exceptions

**The nodejs-24 package only (today that is the nodejs-24-base image), until
2027-01-15 00:00 UTC - final.** Fifteen nodejs-24 CVEs
(4 HIGH, 11 MEDIUM) are suppressed for the `nodejs-24` package only. Wolfi's
security data marks them fixed in nodejs-24 24.24.0-r0, but that package has
not been published yet (newest is 24.22.3-r2: feed indexes checked 2026-12-12,
2026-12-18 and 2026-12-24; the apk solver in the published images re-checked
2026-12-29), so the image cannot pass the publish
gate without them. The fix was still unpublished on the eve of the first expiry
(2026-12-19 00:00 UTC) and of the second (2026-12-26 00:00 UTC), so the entries
were renewed by 7 days each time, on 2026-12-18 and on 2026-12-24 (UTC). On
2026-12-29 (UTC) they were renewed one last time, to 2027-01-15 00:00 UTC,
when nodejs-24-base is retired after its last build on 2027-01-14 (see
[Node 24 retirement](#node-24-retirement-nodejs-24-base)); they will not be
renewed again.
See
[`.trivyignore.yaml`](.trivyignore.yaml) for the ids, the evidence and the
scope. The entries expire on their own, and are removed earlier if 24.24.0 is
published and a fresh build scans clean without them. No other package has an
exception; any image that installs the Wolfi nodejs-24 package is covered, and
today only nodejs-24-base does.

An exception is recorded there only when a fix genuinely does not exist, never
to defer work on a CVE that could be fixed, and every entry carries an expiry so
the build gate fails closed unless it is deliberately renewed.

For the record, one earlier exception ran from 2026-09-14 to 2026-09-26:
[CVE-2026-85091](https://avd.aquasec.com/nvd/cve-2026-85091) in zlib, where
Wolfi's security metadata named a fixed version that had never been published.
Chainguard resolved it by packaging an RC with the fix applied
([wolfi-dev/os#78741](https://github.com/wolfi-dev/os/issues/78741)), and it was
removed once scanners agreed.

## Current Language Versions

* **Go**: 1.25.x (from chainguard/go:latest)
* **Node.js 24**: 24.x with npm and Yarn (from wolfi-base with the nodejs-24 package; npm is not pinned to a major). Exact versions are recorded in `/tmp/versions.txt` inside the image. **To be retired: last build on 2027-01-14 (UTC), no new builds from 2027-01-15 00:00 UTC** ([Node 24 retirement](#node-24-retirement-nodejs-24-base)).
* **Node.js 26**: 26.x with npm and Yarn (from wolfi-base with the nodejs-26 package; npm is not pinned to a major). Exact versions are recorded in `/tmp/versions.txt` inside the image.
* **Python**: 3.13.x and 3.14.x (from wolfi-base with python-3.13/python-3.14 packages), bundling **pip**, **Poetry** and **[uv](https://docs.astral.sh/uv/)** - uv is installed from the Wolfi `uv` package and is the fastest path for dependency resolution in downstream builds. Exact versions of all three are recorded in `/tmp/versions.txt` inside each image and published in that image's release notes.
* **OpenJDK**: 17.x with Maven 3.9.8 (from wolfi-base with openjdk-17 package)
* **Wolfi Base**: Latest minimal Linux distribution
* **FIPS 140-3 Base**: CMVP-validated OpenSSL FIPS Provider 3.1.2, certificate #4985, approved mode enforced ([details](./FIPS.md))
* **FIPS Base**: CMVP-validated OpenSSL FIPS Provider 3.0.9, certificates #4282/#4811 - **retired late December 2026, no longer built or patched; certificates sunset 2026-09-21** ([migration](./FIPS.md#migrating-from-fips-base-to-fips-140-3))
* **Nginx**: 1.29.x with headers-more module (custom build)

### Recommended Version Pinning

All images are tagged with `latest` and we recommend that you use this tag in your Dockerfiles. Because language versions are now pinned in our images, using the `:latest` tag ensures that you always have the most recent security patches and updates without introducing breaking changes.

To ensure that your CI/CD pipeline always uses the latest version of the image, you should use the `--pull` flag in your `docker build` command.

## How to Use

### Ensure your base image is always fresh

By default, `docker build` will use a cached version of a base image if it already exists in the build environment. Because our Dockerfiles use the mutable `:latest` tag, there's a risk that your CI/CD pipeline could use a stale base image, potentially missing critical security patches.

To prevent this, you should add the `--pull` flag to your `docker build` command. This flag explicitly tells Docker to always attempt to pull a newer version of the base image from the remote registry before starting the build.

**In your CI/CD pipelines, always use:**

```shell
docker build --pull -t your-app .
```

**In your Dockerfile:**

```dockerfile
FROM ghcr.io/interrzero/base-docker-images/<image-name>:latest
```

### Authenticating to GHCR

While these images are public and can be pulled without authentication, anonymous pulls are subject to stricter rate limits. For use in CI/CD pipelines or for frequent local development, it is highly recommended to authenticate with a Personal Access Token (PAT) to avoid potential rate-limiting issues.

```shell
export CR_PAT=YOUR_TOKEN
echo $CR_PAT | docker login ghcr.io -u USERNAME --password-stdin
# expected output: Login Succeeded
```

### Use Base Image in Your Project

All currently available images are [listed here](https://github.com/orgs/interrzero/packages?repo_name=base-docker-images).

To use an image in your project, you can use the following snippet:

```shell
FROM ghcr.io/interrzero/base-docker-images/<docker-image-name>:<tag>
```

The base images define no `HEALTHCHECK`: they run no service of their own, and
what "healthy" means depends on your application (its port, endpoint, start-up
time and dependencies). Adopters are responsible for adding a `HEALTHCHECK`, or
an equivalent probe in the orchestrator (for example ECS or Kubernetes health
checks), suited to their application.

Anyone can pull the image locally with their Github [personal access token](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry#authenticating-to-the-container-registry).

### Beta images

The beta images are tested within limited scope and are generally stable but not recommended for production use without thorough testing in lower environments.  We encourage you to use them for testing and development and provide feedback to us to help us get them to GA faster.  If any bugs or unexpected behaviors are encountered, please open an issue using the BUG_REPORT template in this repository with enough detail to reproduce the issue.

#### FIPS-enabled base images

Two FIPS images have been published; only `fips-140-3` is still built. Both load a CMVP-validated OpenSSL FIPS Provider and enforce approved mode, so non-approved algorithms such as MD5 fail rather than silently falling back.

| | [`fips-140-3`](./Dockerfile.fips-140-3) | [`fips-base`](./deprecated.Dockerfile.fips-base) |
|---|---|---|
| Standard | FIPS 140-3 | FIPS 140-2 |
| CMVP certificate | [#4985](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4985) | [#4282](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4282) / [#4811](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4811) |
| Module version | 3.1.2 | 3.0.9 |
| Certificate sunset | 2030-03-10 | **2026-09-21** |
| C library | glibc | musl |
| Status | **Current** | **Retired December 2026** |

**Use `fips-140-3` for new workloads.**

`fips-base` is retired: both FIPS 140-2 certificates behind it reached their sunset date on **2026-09-21** and moved to the CMVP Historical list. Images built after that date were not covered by an active FIPS 140-2 validation. `fips-base` was retired in late December 2026 (last release v1.1.163) and its Dockerfile renamed to [`deprecated.Dockerfile.fips-base`](./deprecated.Dockerfile.fips-base), so it is no longer built; previously published tags stay pullable but receive no further patches. See the [migration notes](./FIPS.md#migrating-from-fips-base-to-fips-140-3) - the libc change from musl to glibc is the part that needs attention.

Neither image runs on an operational environment listed on its certificate, so both rely on user affirmation under CMVP Management Manual 7.9.2. They must not be described as "FIPS validated on Wolfi". [FIPS.md](./FIPS.md) sets out exactly what may and may not be claimed, how to verify approved mode yourself, and why only the FIPS provider is compiled from validated source.

[More information on the FIPS images.](./FIPS.md)

### Nginx Security

#### Overview

If you are using the nginx image provided in this repository, you should also use the `nginx.conf` file in this repository if you need to make any changes to it.  In most cases, you should not need to make any changes to the nginx configuration as it is already matching configuration set up in the container.

Starting nginx as user `root`

The nginx server in the nginx image should be run as user `nginx` for security reasons, but the server can also be started as user `root` in situations where nginx needs to bind to ports <= 1024, i.e. `0.0.0.0:80`.  In those scenarios nginx parent process will be started as `root`, then drop privileges when starting worker processes by switching to user `nginx`.
This mode of operation requires that the following stanza at the top of the [`nginx.conf`](./nginx.conf) config file is uncommented and looks as follows:

```shell
    user nginx;
```

#### Your nginx Container

Running nginx unprivileged, on ports > 1024:

      PID   USER     TIME  COMMAND
      1 nginx     0:00 nginx: master process /usr/sbin/nginx -c /etc/nginx/nginx.conf -e /dev/stderr -g daemon off;
      7 nginx     0:00 nginx: worker process
      8 nginx     0:00 nginx: worker process
      9 nginx     0:00 nginx: worker process
     10 nginx     0:00 nginx: worker process
     11 nginx     0:00 /bin/sh
    232 nginx     0:00 ps aux

Running on lower ports as user `root` and worker processes running as user `nginx` after starting the container, will look similar to the below:

    PID   USER     TIME  COMMAND
      1 root      0:00 nginx: master process /usr/sbin/nginx -c /etc/nginx/nginx.conf -e /dev/stderr -g daemon off;
      8 nginx     0:00 nginx: worker process
      9 nginx     0:00 nginx: worker process
     10 nginx     0:00 nginx: worker process
     11 nginx     0:00 nginx: worker process
     12 root      0:00 /bin/sh
     18 root      0:00 ps aux

Please see the [examples](examples/) directory for an example nginx workload [configuration](examples/default.conf) file and the corresponding [Dockerfile](examples/Dockerfile.example.nginx).

### Go Application Development

For Go applications, see the [examples](examples/) directory for a simple Go hello world example and the corresponding [Dockerfile](examples/Dockerfile.example.go).

## Contributing

### Add New Image

PR to `main` with new Dockerfile in format `Dockerfile.<image-name>`. This will build your Docker image with semver tag `0.0.1`.

### Update Image

1. Merge PR to main.
2. Workflow will diff which Dockerfiles changed and create release tags for them.
3. Workflow triggered by creation of new release tag will build new Docker image, incrementing the patch version and setting it to `latest`.

### Automated Rebuilds

This repository is configured with a daily workflow that automatically scans for and rebuilds images that are out-of-date. This serves as both a safeguard to ensure all changes are eventually built and a way to accelerate the release of security patches and other updates. A rebuild is triggered for an image if any of the following conditions are met:

*   **Unreleased Changes:** The `Dockerfile.*` has been modified since its last release.
*   **Base Image Updates:** The base image specified in the `FROM` instruction has a newer version available.
*   **Security Vulnerabilities:** The daily security scan detects fixable vulnerabilities of `MEDIUM` severity or higher.

This process ensures that the `:latest` tag for each image always includes the most recent security patches and updates.

### Rebuild an Image Manually

To trigger a rebuild of an image, for example to pick up the latest security patches from the base image, you can make a trivial change to the corresponding `Dockerfile.<image-name>` file. For example, you can add a comment to the Dockerfile.

Then, create a pull request with your change targeting the `main` branch. Once the pull request is merged, the "Update Image" workflow will be triggered, and a new version of the image will be built and published.

### Re-run a Failed Signing Job

On a release tag, `publish_image` builds, tests, scans and pushes each architecture by digest, and the separate `sign_and_attest` job then signs, verifies and attests that digest and moves the consumer tags. The signing handoff between them is kept for 7 days, so a failed `sign_and_attest` can be re-run on its own without rebuilding.

That re-run does not rebuild or re-scan: it signs the digest whose scans ran when the build ran, and it moves `latest` to that digest. So re-run `sign_and_attest` alone only when both hold:

*   the build ran less than 24 hours ago, and
*   no newer release tag of that image has published since.

Otherwise cut a new rebuild tag (see [Rebuild an Image Manually](#rebuild-an-image-manually)), so the image is rebuilt and scanned again before it is signed.

## Credits

We would like to extend our sincere gratitude to **Chainguard** for their invaluable contribution to the open-source community. Their dedication to security and innovation has provided us with the hardened, minimal base images that are the foundation of this project.

The images provided by Chainguard are not only free but also meticulously maintained and regularly updated, allowing us to build and distribute our own secure base images with confidence.

To learn more about Chainguard and their mission to secure the software supply chain, please visit their website: [chainguard.dev](https://www.chainguard.dev/)

