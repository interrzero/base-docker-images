#!/usr/bin/env bash
# Select the images a pull request must build, test and scan.
#
# Why: the publish workflow used to keep only the FIRST changed Dockerfile of a
# pull request. A Renovate base-digest update changes every Dockerfile that
# shares the digest and automerges, so the second image merged untested and a
# break in it showed up only at the post-merge release publish. For the same
# reason it built only the FIRST image that COPYs a changed file, so a fix to
# scripts/harden-node-vendor.js (COPYed by both nodejs images) built one of
# them and merged the other untested.
#
# Rules, in order:
#   1. Image-specific: every image whose own Dockerfile.<image> or its own
#      structure test config tests/container-structure/<image>.yaml changed is
#      selected (1a), and so is EVERY image that COPYs or ADDs a changed
#      repository file, per image-build-inputs.sh owners (1b). A Dockerfile
#      that no longer exists (deleted or renamed away) selects nothing. Shared
#      inputs (image-build-inputs.sh shared), composite actions and
#      create-release-tag.yml are skipped here because each owns the whole
#      fleet; rule 2 decides what they build.
#   2. Fallback, only when rule 1 selected no image at all: unchanged from the
#      previous inline logic. Every changed path is mapped to its owning images
#      with image-build-inputs.sh owners (a shared input owns every image;
#      composite actions and create-release-tag.yml also own every image);
#      from the union one image builds - fips-140-3 when present (the riskiest
#      build), else the first owner. No owner at all selects nothing.
#   3. Retired images (go-base, nodejs-base, python-base) are never selected.
#   4. Every selected name must match ^[A-Za-z0-9][A-Za-z0-9._-]*$ because it
#      becomes part of a tag, a file name and a cache scope. A name that does
#      not is reported and the script fails closed.
#
# A pull request that changes this file or image-build-inputs.sh builds every
# image; the publish workflow decides that without calling this script.
#
# Usage:   git diff --name-only BASE HEAD | scripts/select-pr-images.sh
# Run from the repository root (image-build-inputs.sh reads the tree there).
# Input:   changed repository paths on stdin, one per line.
# Output:  selected image base names on stdout, one per line, sorted, unique.
#          Progress notes go to stderr.
# Exit:    0 on success (including "nothing to build"); 1 when an unsafe image
#          name was met; any other non-zero is an error from a helper.
# Side effects: none.
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
inputs_script="${script_dir}/image-build-inputs.sh"

valid_name='^[A-Za-z0-9][A-Za-z0-9._-]*$'

changed_files="$(cat)"

# Rule 1a: images whose own Dockerfile or own structure test config changed.
direct=""
while IFS= read -r path; do
  path="${path#./}"
  image=""
  case "$path" in
    deprecated.Dockerfile.*) ;;
    Dockerfile.*) image="${path#Dockerfile.}" ;;
    tests/container-structure/*.yaml)
      image="${path#tests/container-structure/}"
      image="${image%.yaml}" ;;
  esac
  [ -n "$image" ] || continue
  # Only an image that still has a Dockerfile can build.
  [ -f "Dockerfile.${image}" ] || continue
  echo "Changed: $path -> image $image" >&2
  direct="$(printf '%s\n%s\n' "$direct" "$image")"
done <<< "$changed_files"

# Rule 1b: every image that COPYs or ADDs a changed file. The shared list is
# read once; a path on it owns every image, so it is left to rule 2 instead of
# selecting the fleet here.
shared_list="$(bash "$inputs_script" shared)"
while IFS= read -r path; do
  path="${path#./}"
  [ -n "$path" ] || continue
  case "$path" in
    # Rule 1a already decided these.
    Dockerfile.*|deprecated.Dockerfile.*|tests/container-structure/*.yaml) continue ;;
    # These own the whole fleet; rule 2 picks one stand-in for them.
    .github/actions/*|.github/workflows/create-release-tag.yml) continue ;;
  esac
  if grep -qxF -- "$path" <<< "$shared_list"; then
    continue
  fi
  # owners prints nothing and exits 0 for an unowned path (README, docs), so a
  # non-zero exit is a real error and stops the script (set -e).
  path_owners="$(bash "$inputs_script" owners "$path")"
  [ -n "$path_owners" ] || continue
  echo "Build input $path is copied by: ${path_owners//$'\n'/ }" >&2
  direct="$(printf '%s\n%s\n' "$direct" "$path_owners")"
done <<< "$changed_files"

selected="$direct"

# Rule 2: the previous single-image fallback, used only when rule 1 found none.
if [ -z "$(awk 'NF' <<< "$direct")" ]; then
  owning_images=""
  while IFS= read -r path; do
    path="${path#./}"
    [ -n "$path" ] || continue
    case "$path" in
      .github/actions/*|.github/workflows/create-release-tag.yml)
        path_owners="$(find . -maxdepth 1 -name 'Dockerfile.*' ! -name 'deprecated.Dockerfile.*' | sed 's#^\./Dockerfile\.##' | sort)" ;;
      *)
        # owners prints nothing and exits 0 for an unowned path, so a
        # non-zero exit is a real error and stops the script (set -e).
        path_owners="$(bash "$inputs_script" owners "$path")" ;;
    esac
    if [ -n "$path_owners" ]; then
      echo "Build input $path is owned by: ${path_owners//$'\n'/ }" >&2
      owning_images="$(printf '%s\n%s\n' "$owning_images" "$path_owners")"
    fi
  done <<< "$changed_files"
  owning_images="$(awk 'NF && !seen[$0]++' <<< "$owning_images")"
  if grep -qxF -- 'fips-140-3' <<< "$owning_images"; then
    selected="fips-140-3"
  elif [ -n "$owning_images" ]; then
    selected="$(head -n 1 <<< "$owning_images")"
  fi
  if [ -n "$selected" ]; then
    echo "No image-specific input changed; shared build inputs changed, building $selected" >&2
  fi
fi

# Rules 3 and 4: drop retired images, refuse unsafe names, print the rest.
status=0
while IFS= read -r image; do
  [ -n "$image" ] || continue
  case "$image" in
    go-base|nodejs-base|python-base)
      echo "Image $image is deprecated; not building it." >&2
      continue ;;
  esac
  if ! [[ "$image" =~ $valid_name ]]; then
    echo "::error::Refusing image name with unsafe characters: Dockerfile.${image}" >&2
    status=1
    continue
  fi
  echo "$image"
done < <(printf '%s\n' "$selected" | awk 'NF' | sort -u)
exit "$status"
