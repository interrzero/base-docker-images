#!/usr/bin/env bash
# read-signing-handoff.sh - validate the signing handoff and expose it as step outputs.
#
# What and why:
#   publish_image (which also runs on pull requests, so holds no id-token)
#   pushes each architecture by digest and writes a handoff directory with
#   three files: `digest`, `tags` and `image-exists`. The tag-only
#   sign_and_attest job downloads it, and this script turns it into step
#   outputs for the cosign signing, verification, attestation and tag steps.
#   It validates every value first, so a malformed or tampered value fails
#   loudly instead of signing a malformed digest or moving a tag outside this
#   image's repository:
#     - image-exists is exactly `true` or `false`;
#     - digest is empty or matches ^sha256:[0-9a-f]{64}$ (always single line,
#       so it cannot inject extra output lines);
#     - when image-exists is `false` (the image must be signed): digest is
#       non-empty, tags has at least one non-empty line, and every non-empty
#       tags line starts with ${REGISTRY}/${REPOSITORY}/${IMAGE_NAME}: and
#       is followed by exactly one Docker tag (^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$),
#       so no line can smuggle a second tag past the check when the consumers
#       word-split the tags;
#     - when image-exists is `true` (already published, signing is skipped):
#       digest may be empty and tags are not required or checked.
#   Not checked: which tags are expected. The reader does not know the
#   metadata-action tag set, so a tags file cut short at a line boundary (one
#   of several tags missing) passes as long as each remaining line is valid;
#   so does a tag cut mid-name that is still a valid tag. A cut digest fails.
#   The multi-line `tags` output uses a random heredoc delimiter from
#   `openssl rand -hex 16`, so no tags line (for example `EOF`) can end the
#   value early or smuggle in another output.
#
# Usage:
#   REGISTRY=ghcr.io REPOSITORY=owner/repo IMAGE_NAME=python-3.14-base \
#   GITHUB_OUTPUT=/path/to/output scripts/read-signing-handoff.sh <handoff-dir>
#
# Inputs:
#   $1             handoff directory holding digest, tags, image-exists.
#   REGISTRY       registry host, e.g. ghcr.io (required, non-empty).
#   REPOSITORY     owner/repo, e.g. interrzero/base-docker-images (required).
#                  Must match the case used in the tags (docker/metadata-action
#                  lower-cases image names), so pass a lower-cased value.
#   IMAGE_NAME     image name as used in the tags (required).
#   GITHUB_OUTPUT  file the step outputs are appended to (required).
#
# Outputs:
#   Appended to "$GITHUB_OUTPUT" only after all checks pass:
#     image_exists=<true|false>
#     digest=<sha256:... or empty>
#     tags<<<random delimiter>  ... one tag per line ...  <random delimiter>
#   stderr: one `::error::` line per problem on failure.
#
# Exit codes:
#   0  handoff valid, outputs written.
#   1  validation error (bad or missing handoff file or value); nothing written.
#   2  usage error (wrong argument count, missing directory or env var).
#
# Side effects:
#   Appends to "$GITHUB_OUTPUT". Reads the three handoff files. Nothing else.
#
# Portability: bash 3.2 (macOS) and GNU bash; regexes live in variables.

set -euo pipefail

usage() {
  echo "usage: REGISTRY=... REPOSITORY=... IMAGE_NAME=... GITHUB_OUTPUT=... $0 <handoff-dir>" >&2
  exit 2
}

[ "$#" -eq 1 ] || usage
dir="$1"
if [ ! -d "${dir}" ]; then
  echo "::error::handoff directory not found: ${dir}" >&2
  exit 2
fi
for var in REGISTRY REPOSITORY IMAGE_NAME GITHUB_OUTPUT; do
  # ${!var} is indirect expansion; ":-" keeps set -u from aborting on unset.
  if [ -z "${!var:-}" ]; then
    echo "::error::required environment variable ${var} is not set" >&2
    exit 2
  fi
done

digest_re='^sha256:[0-9a-f]{64}$'
# Docker tag grammar: a word character first, then up to 127 of [A-Za-z0-9_.-].
# No whitespace, colon, @ or glob characters can pass.
tag_re='^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$'
prefix="${REGISTRY}/${REPOSITORY}/${IMAGE_NAME}:"

fail=0
error() {
  echo "::error::$*" >&2
  fail=1
}

for f in digest tags image-exists; do
  if [ ! -f "${dir}/${f}" ] || [ ! -r "${dir}/${f}" ]; then
    echo "::error::signing handoff file missing or unreadable: ${dir}/${f}" >&2
    exit 1
  fi
done

# $(< file) reads the file and drops trailing newlines (publish_image writes
# each value with printf '%s\n'). Embedded newlines are kept, so a two-line
# value fails the exact-match checks below.
image_exists="$(< "${dir}/image-exists")"
digest="$(< "${dir}/digest")"
tags="$(< "${dir}/tags")"

if [ "${image_exists}" != "true" ] && [ "${image_exists}" != "false" ]; then
  error "image-exists must be exactly true or false, got: ${image_exists}"
fi

# Checked on both paths: a digest is either absent or one well-formed line.
if [ -n "${digest}" ] && ! [[ ${digest} =~ ${digest_re} ]]; then
  error "digest must match sha256:<64 lowercase hex>, got: ${digest}"
fi

if [ "${image_exists}" = "false" ]; then
  if [ -z "${digest}" ]; then
    error "digest is empty but image-exists is false (the image must be signed)"
  fi
  tag_count=0
  while IFS= read -r line || [ -n "${line}" ]; do
    [ -n "${line}" ] || continue
    tag_count=$((tag_count + 1))
    # Quoted "${prefix}" makes the case pattern a literal string, not a glob.
    case "${line}" in
      "${prefix}"?*)
        # The consumers word-split the tags (`for tag in ${TAGS}`), so what
        # follows the prefix must be exactly one Docker tag: a space would
        # carry a second, foreign tag past the prefix check, and a glob
        # character could expand against the checkout.
        tag="${line#"${prefix}"}"
        if ! [[ ${tag} =~ ${tag_re} ]]; then
          error "not a valid Docker tag after ${prefix}: ${line}"
        fi
        ;;
      *) error "tag outside ${prefix}<tag>: ${line}" ;;
    esac
  done < "${dir}/tags"
  if [ "${tag_count}" -eq 0 ]; then
    error "tags is empty but image-exists is false (the image needs consumer tags)"
  fi
fi

if [ "${fail}" -ne 0 ]; then
  exit 1
fi

# Random delimiter for the multi-line value; checked so an openssl failure or
# odd output never yields an empty or guessable delimiter.
delimiter="SIGNING_HANDOFF_$(openssl rand -hex 16)"
if ! [[ ${delimiter} =~ ^SIGNING_HANDOFF_[0-9a-f]{32}$ ]]; then
  echo "::error::could not generate a random output delimiter" >&2
  exit 1
fi

{
  printf 'image_exists=%s\n' "${image_exists}"
  printf 'digest=%s\n' "${digest}"
  printf 'tags<<%s\n' "${delimiter}"
  if [ -n "${tags}" ]; then
    printf '%s\n' "${tags}"
  fi
  printf '%s\n' "${delimiter}"
} >> "${GITHUB_OUTPUT}"
