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
#   What is searched: every line of the file EXCEPT comment lines and the
#   value of a `run:` key (a block scalar `run: |` or a plain `run: cmd`,
#   with every following line indented deeper than the `run:` line). Shell
#   text in a run step (a sed or grep pattern, an echo) never counts. On any
#   other line the two patterns below are found ANYWHERE and every match
#   counts, so a cosign install counts in any YAML shape: block style, a flow
#   mapping (`- { uses: ..., with: { cosign-release: ... } }`), a folded or
#   literal scalar (`uses: >-` with the ref on the next line) or behind a tag
#   (`uses: !!str ...`). Text that merely names the action outside a run
#   value and outside a comment counts too: that fails closed.
#
#   Rules:
#     - exactly 2 `cosign-release` keys (quoted or not, any letter case);
#     - each value, surrounding whitespace trimmed, matches
#       ^v[0-9]+\.[0-9]+\.[0-9]+$ exactly (a quoted value, a trailing comment,
#       a pre-release, a missing or capital "v" or a ${{ }} expression all
#       fail); in a flow mapping the value ends at "," or "}";
#     - the two values are equal;
#     - exactly 2 `sigstore/cosign-installer@<ref>` references (owner/repo in
#       any letter case, since GitHub resolves them case-insensitively), each
#       ref a full 40-hex LOWERCASE commit SHA, and the two refs equal.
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

# The pin key anywhere on a line, quoted or not ("cosign-release": is the same
# YAML key). Group 1 is the raw value, up to "," or "}" (a flow mapping) or
# the end of the line.
pin_re="cosign-release[\"']?[[:space:]]*:([^,}]*)"
pin_value_re='^v[0-9]+\.[0-9]+\.[0-9]+$'
# An installer reference anywhere on a line. Group 1 is the ref after "@", up
# to whitespace, a quote, "," "}" or "#" (so a "# vX" comment, a closing quote
# or the rest of a flow mapping is never part of it).
installer_re="sigstore/cosign-installer@([^[:space:]\"',}#]*)"
sha_re='^[0-9a-f]{40}$'
# A `run:` key (optionally on the `- ` line that opens a step, quoted or not).
run_key_re="^(-[[:space:]]+)?[\"']?run[\"']?[[:space:]]*:"
# Both patterns are matched case-insensitively (nocasematch, switched on only
# around each match): GitHub resolves an action's owner/repo without regard to
# case, so Sigstore/Cosign-Installer is still a cosign install and must count.
# It is switched off again before any value is checked, so the SHA must be
# lowercase hex and the pin must start with a lowercase "v".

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
# Indentation of the `run:` line whose value is being skipped; -1 when none.
run_indent=-1

# One pin value (raw text after the key's colon): count and validate it.
check_pin() {
  local value
  value="$(trim "$1")"
  pin_count=$((pin_count + 1))
  if ! [[ ${value} =~ ${pin_value_re} ]]; then
    error "${wf}:${lineno}: cosign-release must be a bare vX.Y.Z literal, got: ${value}"
  elif [ -z "${first_pin}" ]; then
    first_pin="${value}"
  elif [ "${value}" != "${first_pin}" ]; then
    error "${wf}:${lineno}: cosign-release ${value} differs from ${first_pin}"
  fi
}

# One installer ref (the text after "@"): count and validate it.
check_installer() {
  local ref="$1"
  installer_count=$((installer_count + 1))
  if ! [[ ${ref} =~ ${sha_re} ]]; then
    error "${wf}:${lineno}: sigstore/cosign-installer must be pinned to a 40-hex commit SHA, got: ${ref}"
  elif [ -z "${first_sha}" ]; then
    first_sha="${ref}"
  elif [ "${ref}" != "${first_sha}" ]; then
    error "${wf}:${lineno}: sigstore/cosign-installer@${ref} differs from @${first_sha}"
  fi
}

# `|| [ -n "${line}" ]` keeps a last line that has no trailing newline.
while IFS= read -r line || [ -n "${line}" ]; do
  lineno=$((lineno + 1))
  stripped="${line#"${line%%[![:space:]]*}"}"
  indent=$(( ${#line} - ${#stripped} ))

  # Inside a run: value: blank lines and lines indented deeper than the run:
  # line belong to it (block scalar or continued plain scalar) and are skipped.
  if [ "${run_indent}" -ge 0 ]; then
    if [ -z "${stripped}" ] || [ "${indent}" -gt "${run_indent}" ]; then
      continue
    fi
    run_indent=-1
  fi
  # Comment lines never count.
  case "${stripped}" in
    '#'*) continue ;;
  esac
  # A run: line starts a skipped value; its own text (a one-line command) is
  # part of that value and is skipped too.
  if [[ ${stripped} =~ ${run_key_re} ]]; then
    run_indent="${indent}"
    continue
  fi

  # Every pin and every installer ref on the line, in any letter case. After
  # each match nocasematch is switched off BEFORE the value is checked, and the
  # line is cut after the exact matched text (a quoted, so literal, pattern)
  # to find the next match.
  rest="${line}"
  while :; do
    shopt -s nocasematch
    found=0
    if [[ ${rest} =~ ${pin_re} ]]; then
      found=1
      matched="${BASH_REMATCH[0]}"
      raw="${BASH_REMATCH[1]}"
    fi
    shopt -u nocasematch
    [ "${found}" -eq 1 ] || break
    rest="${rest#*"${matched}"}"
    check_pin "${raw}"
  done
  rest="${line}"
  while :; do
    shopt -s nocasematch
    found=0
    if [[ ${rest} =~ ${installer_re} ]]; then
      found=1
      matched="${BASH_REMATCH[0]}"
      raw="${BASH_REMATCH[1]}"
    fi
    shopt -u nocasematch
    [ "${found}" -eq 1 ] || break
    rest="${rest#*"${matched}"}"
    check_installer "${raw}"
  done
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
