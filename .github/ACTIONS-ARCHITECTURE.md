# GitHub Actions Architecture

## Workflow Overview

| Workflow | Trigger | Purpose |
|---|---|---|
| **create-release-tag** | Push to main | Detects changed Dockerfiles, creates `release/*/vX.Y.Z` tags |
| **publish-base-images** | Release tag push or PR | Core pipeline: build, test, scan, push, sign, release, manifests |
| **daily-scan-and-rebuild** | Daily cron / manual | Scans GHCR images with Trivy, triggers rebuilds if upstream base updated |
| **manual-build-trigger** | GitHub UI dispatch | Manually trigger builds for specific or all images |
| **auto-approve-renovate** | Renovate PR opened | Approves Renovate PRs with the workflow's github.token as github-actions[bot]; that does not satisfy main's code-owner review, so the owner approves/merges Renovate PRs (`platformAutomerge` waits for that) |

PR builds (publish-base-images): `scripts/select-pr-images.sh` picks every image the PR changes, and each builds, tests and scans on both architectures as its own `publish_image` matrix leg: every image whose `Dockerfile.*` or `tests/container-structure/<image>.yaml` changed, plus every image that COPYs a changed file (`scripts/image-build-inputs.sh owners`); a deleted Dockerfile selects nothing. Only when none of those match, a change to a shared input (`scripts/image-build-inputs.sh shared`), a composite action or create-release-tag.yml (each owns all images) builds one stand-in: `fips-140-3` if it is an owner, else the first owner; no owner builds nothing. Exception: a PR that changes `scripts/select-pr-images.sh` or `scripts/image-build-inputs.sh` builds every image (decided in the set-tag step, without calling the selector), and as shared inputs their merge re-tags every image.

## Flow Diagram

```
ENTRY POINTS (TRIGGERS)

  [Renovate Bot]        [Push to main]     [Release Tag]      [Daily Cron]     [Manual UI]
   opens/updates PR      Dockerfile change   release/**/v*      10:00 UTC        workflow_dispatch
       |                      |                  |                  |                |
       |                      |                  |                  |                |
       v                      v                  v                  v                v


FLOW 1: AUTOMATED TAGGING (on push to main)

  push to main
       |
       v
  +------------------------------------------+
  |  CREATE RELEASE TAG                       |
  |  create-release-tag.yml                   |
  |                                           |
  |  detect_changed_images                    |
  |  +- Checkout (fetch-depth: 0)             |
  |  +- Find all Dockerfile.* files           |
  |  +- Compare each to its latest tag        |
  |  +- Build JSON matrix of changed images   |
  |         |                                 |
  |         v (if has_changes)                |
  |  create_release_tags [matrix: image]      |
  |  +- Find latest tag per image             |
  |  +- Calculate next semver (patch bump)    |
  |  +- Create & push release/<name>/vX.Y.Z  |
  +---------------------+--------------------+
                        |
                        | pushes release tag
                        v

FLOW 2: BUILD & PUBLISH (on release tag push)

  release/**  tag pushed
       |
       v
  +------------------------------------------------------------------------+
  |  PUBLISH BASE DOCKER IMAGES                                             |
  |  publish-base-images.yml                                                |
  |                                                                         |
  |  +-------------------------------+                                      |
  |  | generate-matrix               |                                      |
  |  | +- Parse tag -> image name    |                                      |
  |  | +- Check deprecated images    |                                      |
  |  | +- Output: image-base-name,   |                                      |
  |  |    is_deprecated, tag, tags   |                                      |
  |  +---------------+---------------+                                      |
  |                   | (if NOT deprecated and tags not empty)              |
  |                   v                                                     |
  |  +------------------------------------------------------+              |
  |  | publish_image [matrix: tag x platform]                |              |
  |  |                                                       |              |
  |  |  +- Parse image context (composite action)            |              |
  |  |  +- Check Dockerfile exists                           |              |
  |  |  +- Check Dockerfile changed since prev tag           |              |
  |  |  +- Check if image already published                  |              |
  |  |  +- Setup Docker (QEMU + Buildx + GHCR login)        |              |
  |  |  +- Extract metadata (tags, labels)                   |              |
  |  |  |                                                    |              |
  |  |  |  +--- BUILD --------------------------+            |              |
  |  |  +--| docker/build-push-action            |           |              |
  |  |  |  | load: true, push: false (local)     |           |              |
  |  |  |  +------------------------------------+            |              |
  |  |  |                                                    |              |
  |  |  |  +--- TEST ---------------------------+            |              |
  |  |  +--| Container structure tests           |           |              |
  |  |  |  +------------------------------------+            |              |
  |  |  |                                                    |              |
  |  |  |  +--- SCAN ---------------------------+            |              |
  |  |  +--| Trivy (CRITICAL,HIGH,MEDIUM)        |           |              |
  |  |  |  | exit-code: 1 (fail on vulns)        |           |              |
  |  |  |  +------------------------------------+            |              |
  |  |  |                                                    |              |
  |  |  |  +--- PUSH ---------------------------+            |              |
  |  |  +--| docker/build-push-action            |           |              |
  |  |  |  | push: true + provenance + SBOM      |           |              |
  |  |  |  +------------------------------------+            |              |
  |  |  |                                                    |              |
  |  |  +- Install cosign + smoke test (PRs only)            |              |
  |  |  +- Extract language versions                         |              |
  |  |  +- Upload versions artifact                          |              |
  |  |  +- Record handoff + cosign pin check                 |              |
  |  |  +- Rehearse handoff reader (PRs only)                |              |
  |  |  +- Upload signing handoff (tags only)                |              |
  |  +----------------------------+-------------------------+              |
  |                               |                                        |
  |                               v                                        |
  |  +------------------------------------------------------+              |
  |  | sign_and_attest [tags only; matrix: amd64, arm64]     |              |
  |  |  (only job with id-token / attestations: write)       |              |
  |  |  +- Download + validate signing handoff (script)      |              |
  |  |  +- cosign sign (keyless/Sigstore) + verify           |              |
  |  |  +- actions/attest-build-provenance                   |              |
  |  |  +- Apply consumer tags (after signing)               |              |
  |  +----------------------------+-------------------------+              |
  |                               |                                        |
  |                               v                                        |
  |  +------------------------------------------+                          |
  |  | create_release                            |                          |
  |  | +- Download version artifacts             |                          |
  |  | +- Build release body (pull/verify docs)  |                          |
  |  | +- Create GitHub Release                  |                          |
  |  +---------------------+--------------------+                          |
  |                         |                                              |
  |                         v                                              |
  |  +------------------------------------------+                          |
  |  | create_multiarch_manifests                |                          |
  |  | +- Login to GHCR                          |                          |
  |  | +- Get platform-specific digests          |                          |
  |  | +- Create unified manifest (:version)     |                          |
  |  | +- Create unified manifest (:latest)      |                          |
  |  | +- Verify manifests                       |                          |
  |  +------------------------------------------+                          |
  +------------------------------------------------------------------------+
                        |
                        | workflow completes
                        v

FLOW 3: RENOVATE AUTO-MANAGEMENT

  Renovate Bot opens/syncs PR
       |
       v
  +-------------------------+
  | AUTO-APPROVE            |   Renovate's platformAutomerge merges only
  | auto-approve-           |   after the owner's code-owner approval:
  | renovate.yml            |   the bot approval here does not count.
  |                         |
  | pull_request            |   Update classification (digest/minor/
  | +- If author id is      |   patch/major) is also configured in
  | |  renovate[bot]        |   renovate.json packageRules.
  | +- Approve PR via       |
  |    github.token         |
  +-------------------------+


FLOW 4: DAILY VULNERABILITY SCAN & REBUILD

  Cron (daily 10:00 UTC) or manual dispatch
       |
       v
  +------------------------------------------------------------+
  |  VULNERABILITY SCAN AND REBUILD                             |
  |  daily-scan-and-rebuild.yml                                 |
  |                                                             |
  |  +- Discover all Dockerfile.* images                        |
  |  +- For each image, for each platform (amd64, arm64):       |
  |  |   +- Trivy scan GHCR :latest (CRITICAL,HIGH,MEDIUM)     |
  |  |                                                          |
  |  +- If vulns found:                                         |
  |  |   +- Check if upstream base image has newer digest       |
  |  |   +- If base updated -> add to rebuild list              |
  |  |   +- If base same -> skip (rebuild won't help)           |
  |  |                                                          |
  |  +- Also check: Dockerfile changed since last release?      |
  |  |                                                          |
  |  +- Create rebuild tags: release/<name>/vX.Y.Z+rebuild.TS  |
  |       |                                                     |
  +-------+-----------------------------------------------------+
          |
          | pushes release tag
          v
       (triggers FLOW 2: Publish Base Docker Images)


FLOW 5: MANUAL BUILD TRIGGER

  workflow_dispatch (GitHub UI)
  inputs: images, reason
       |
       v
  +--------------------------------------------------+
  |  MANUAL BUILD TRIGGER                             |
  |  manual-build-trigger.yml                         |
  |                                                   |
  |  trigger_builds                                   |
  |  +- If images specified -> use those              |
  |  +- If empty -> discover all Dockerfile.*         |
  |  +- For each image:                               |
  |  |   +- Find latest tag, bump patch version       |
  |  |   +- Create & push release/<name>/vX.Y.Z      |
  |  +- Print build summary                          |
  |       |                                           |
  +-------+-------------------------------------------+
          |
          | pushes release tag(s)
          v
       (triggers FLOW 2: Publish Base Docker Images)


COMPOSITE ACTIONS (shared helpers)

  .github/actions/
  +-- parse-image-context   -> Extracts image-name, version, platform-suffix from tag
  +-- setup-docker          -> QEMU + Buildx + GHCR login
  +-- extract-versions      -> Pulls language runtime versions from built image
  +-- scan-image            -> Reusable Trivy scan wrapper


END-TO-END HAPPY PATH

  Renovate PR -> Auto-Approve (bot) -> Owner approval or merge -> Detect Changes -> Create Tag
       -> Build (amd64+arm64) -> Test -> Scan -> Push -> Sign -> Attest
       -> GitHub Release -> Multi-arch Manifest

  Daily Scan -> Find Vulns + Outdated Base -> Rebuild Tag -> (same build pipeline)

  Manual Trigger -> Create Tag(s) -> (same build pipeline)
```

## Key Design Principle

Everything converges on release tags. Whether it's a code change, a daily scan, or a manual trigger, they all create `release/<image>/v*` tags which trigger the single `publish-base-images` pipeline that handles the full build-test-scan-sign-publish lifecycle.
