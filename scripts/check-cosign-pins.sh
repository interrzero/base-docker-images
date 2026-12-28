#!/usr/bin/env bash
# check-cosign-pins.sh - fail if the cosign pins in a workflow drift apart.
#
# What and why:
#   The publish workflow installs cosign in two jobs (publish_image, for the
#   pull request smoke test, and sign_and_attest, for the real signing). Each
#   "Install cosign" step carries a literal `cosign-release:` pin with its own
#   Renovate comment, so Renovate bumps both together. If they ever disagree,
#   pull requests would smoke-test a different cosign from the one that signs
#   releases. This script is the drift check. It also requires both steps to
#   use the same sigstore/cosign-installer commit SHA.
#
#   Rules:
#     - exactly 2 lines whose first token is the key `cosign-release:` (the
#       match is anchored at line start after indentation, so the same text
#       inside a sed or grep pattern in a run: block never counts; the key
#       counts quoted or not and in any letter case);
#     - each value, surrounding whitespace trimmed, matches
#       ^v[0-9]+\.[0-9]+\.[0-9]+$ exactly (a quoted value, a trailing comment,
#       a pre-release, a missing "v" or a ${{ }} expression all fail);
#     - the two values are equal;
#     - exactly 2 `uses: sigstore/cosign-installer@<ref>` lines (key and value
#       quoted or not, owner/repo in any letter case, since GitHub resolves
#       them case-insensitively), each ref a full 40-hex lowercase commit SHA,
#       and the two refs equal.
#
# Usage:
#   scripts/check-cosign-pins.sh <workflow-file>
#   e.g. scripts/check-cosign-pins.sh .github/workflows/publish-base-images.yml
#
# Inputs:
#   $1  path to the workflow YAML file (read only).
#
# Outputs:
#   stdout  on success, the shared pin (e.g. v3.1.7) and a newline, nothing else.
#   stderr  on failure, one `::error::` line per problem (GitHub annotations).
#
# Exit codes:
#   0  both pins and both installer refs present, well formed and equal.
#   1  any validation failure.
#   2  usage error (wrong argument count, file missing or unreadable).
#
# Side effects:
#   None. Reads one file; writes nothing to disk.
#
# Portability: bash 3.2 (macOS) and GNU bash (ubuntu runners). No arrays, no
# mapfile, no GNU-only tool flags; regexes live in variables because bash 3.2
# and later disagree on quoting inside [[ =~ ]].

set -euo pipefail

usage() {
  echo "usage: $0 <workflow-file>" >&2
  exit 2
}

[ "$#" -eq 1 ] || usage
wf="$1"
if [ ! -f "${wf}" ] || [ ! -r "${wf}" ]; then
  echo "::error::workflow file not found or unreadable: ${wf}" >&2
  exit 2
fi

# Key line: indentation, then the key as the first token on the line, quoted
# or not ("cosign-release": is the same YAML key). Group 1 is the raw value.
pin_key_re="^[[:space:]]+[\"']?cosign-release[\"']?[[:space:]]*:(.*)\$"
pin_value_re='^v[0-9]+\.[0-9]+\.[0-9]+$'
# A step's `uses:` key, optionally on the `- ` line that opens the step, key
# and value quoted or not. Group 2 is the ref after "@" (no quotes, no comment).
installer_re="^[[:space:]]+(-[[:space:]]+)?[\"']?uses[\"']?[[:space:]]*:[[:space:]]*[\"']?sigstore/cosign-installer@([^[:space:]\"']*)"
sha_re='^[0-9a-f]{40}$'
# Both keys are matched case-insensitively (nocasematch, scoped to the two
# matches below): GitHub resolves an action's owner/repo without regard to
# case, so Sigstore/Cosign-Installer is still a cosign install and must count.

fail=0
error() {
  echo "::error::$*" >&2
  fail=1
}

# Trim leading and trailing whitespace with parameter expansion only.
trim() {
  local s="$1"
  s="${s#"${s%%[![:space:]]*}"}"
  s="${s%"${s##*[![:space:]]}"}"
  printf '%s' "${s}"
}

pin_count=0
first_pin=""
installer_count=0
first_sha=""
lineno=0

# `|| [ -n "${line}" ]` keeps a last line that has no trailing newline.
while IFS= read -r line || [ -n "${line}" ]; do
  lineno=$((lineno + 1))

  # Match both keys case-insensitively, then switch nocasematch off again so
  # the value checks below (a lowercase-hex SHA, a lowercase "v") stay exact.
  is_pin=0
  is_installer=0
  raw_value=""
  ref=""
  shopt -s nocasematch
  if [[ ${line} =~ ${pin_key_re} ]]; then
    is_pin=1
    raw_value="${BASH_REMATCH[1]}"
  fi
  if [[ ${line} =~ ${installer_re} ]]; then
    is_installer=1
    ref="${BASH_REMATCH[2]}"
  fi
  shopt -u nocasematch

  if [ "${is_pin}" -eq 1 ]; then
    pin_count=$((pin_count + 1))
    # Everything after the key's colon is the raw value.
    value="$(trim "${raw_value}")"
    if ! [[ ${value} =~ ${pin_value_re} ]]; then
      error "${wf}:${lineno}: cosign-release must be a bare vX.Y.Z literal, got: ${value}"
    elif [ -z "${first_pin}" ]; then
      first_pin="${value}"
    elif [ "${value}" != "${first_pin}" ]; then
      error "${wf}:${lineno}: cosign-release ${value} differs from ${first_pin}"
    fi
  fi

  if [ "${is_installer}" -eq 1 ]; then
    installer_count=$((installer_count + 1))
    # ref (captured above) stops at whitespace or a quote, so a "# vX" comment
    # or the closing quote of a quoted value is never part of it.
    if ! [[ ${ref} =~ ${sha_re} ]]; then
      error "${wf}:${lineno}: sigstore/cosign-installer must be pinned to a 40-hex commit SHA, got: ${ref}"
    elif [ -z "${first_sha}" ]; then
      first_sha="${ref}"
    elif [ "${ref}" != "${first_sha}" ]; then
      error "${wf}:${lineno}: sigstore/cosign-installer@${ref} differs from @${first_sha}"
    fi
  fi
done < "${wf}"

if [ "${pin_count}" -ne 2 ]; then
  error "${wf}: expected exactly 2 cosign-release pins, found ${pin_count}"
fi
if [ "${installer_count}" -ne 2 ]; then
  error "${wf}: expected exactly 2 sigstore/cosign-installer refs, found ${installer_count}"
fi

if [ "${fail}" -ne 0 ]; then
  exit 1
fi

printf '%s\n' "${first_pin}"
