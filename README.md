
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
2027-01-02 00:00 UTC.** Fifteen nodejs-24 CVEs
(4 HIGH, 11 MEDIUM) are suppressed for the `nodejs-24` package only. Wolfi's
security data marks them fixed in nodejs-24 24.24.0-r0, but that package has
not been published to any feed yet (newest is 24.22.3-r2, checked 2026-12-12,
2026-12-18 and 2026-12-24), so the image cannot pass the publish gate without
them. The fix was still unpublished on the eve of the first expiry (2026-12-19
00:00 UTC) and of the second (2026-12-26 00:00 UTC), so the entries were
renewed by 7 days each time, on 2026-12-18 and on 2026-12-24 (UTC).
See
[`.trivyignore.yaml`](.trivyignore.yaml) for the ids, the evidence and the
scope. The entries expire on their own and are removed as soon as 24.24.0 is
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
* **Node.js 24**: 24.x with npm and Yarn (from wolfi-base with the nodejs-24 package; npm is not pinned to a major). Exact versions are recorded in `/tmp/versions.txt` inside the image.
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

