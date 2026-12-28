#!/usr/bin/env bash
# Open, update or close the "publish blocked" issue for an image.
#
# A failed publish used to be visible only as a red run in the Actions tab.
# When python-3.13-base and python-3.14-base were rejected by their own gate on
# 2026-10-02, the published :latest silently stayed on the 2026-09-30 build for
# about nine hours while a downstream consumer's REQUIRED scan went red against
# it. Nothing told anyone: no issue, no message, and the daily job that
# dispatched the rebuild never checked whether the rebuild it asked for landed.
#
# One issue per image, reused rather than duplicated, closed automatically by
# the next successful publish of that image so the tracker reflects reality
# without anyone tidying it.
#
# Usage:
#   publish-failure-issue.sh open  <image> <run-url> [run-id]
#   FINDINGS_FILE=<scanner-output> publish-failure-issue.sh open <image> <run-url>
#   publish-failure-issue.sh close <image> <run-url>
#
# Where the findings come from, in "open" mode:
#   FINDINGS_FILE set and readable - read from that file. For a caller that
#     runs INSIDE the job that is failing (the daily check of the published
#     :latest): that job's log is not readable until the job ends, so a run id
#     cannot help it, but it already holds the scanner output it just printed.
#     Without this, issue #589 claimed "no CVE findings" for a MEDIUM CVE.
#   otherwise, with a run id - read from the logs of that run's FAILED JOBS.
#   FINDINGS_FILE set but not a readable regular file (missing, unreadable, a
#     directory) - warn on stderr and use the run id path.
#
# What the issue shows, from FINDINGS_FILE:
#   title - the count of DISTINCT CVE/GHSA ids among the finding rows (trivy's
#     own "<timestamp><TAB>LEVEL<TAB>" log lines are not rows), by the same
#     rule as the run id path. The count is never capped; the run id path's
#     body lists at most 40 lines and marks the cut.
#   body  - trivy's table as printed: the file's lines from the first line
#     matching "Total: <n>" to the end of the file, in the file's order (no
#     sorting, no de-duplication), so continuation rows that name further
#     affected packages are kept. Over 60 lines, the first 60 are kept and the
#     line "... truncated - see the run log" is added. A file with finding
#     rows but no "Total:" line shows the rows themselves (at most 40, with
#     the same marker when more were cut).
#   A readable file with no finding rows at all - no CVE or GHSA row; a
#     "Total:" line alone is not one (an empty, truncated or killed scan, or
#     one cut off right after its "Total:" line) - is titled "<image>: publish blocked - scanner output had no finding
#     rows" - the same prefix, so the open issue is still reused - with the
#     file's last 20 lines as the body, and a warning on stderr.
#
# Scanner text is untrusted (an advisory title is written by a third party).
# Whatever the body source - the file, the failed job logs or a gate's error
# lines - control bytes other than tab and newline are deleted, and the text
# is fenced with one more backtick than its longest backtick run (at least
# three), so nothing in it can close the fence and render as markdown.
#
# Requires gh with issues:write. GH_TOKEN must be set by the caller.
set -euo pipefail
# Byte semantics for every text tool below (grep, sed, awk, sort, tr): scanner
# text is untrusted and may hold bytes that are not valid UTF-8. Under a UTF-8
# locale such a byte makes some sed and awk builds stop and makes GNU grep treat
# the input as binary, which drops finding rows from the count and the body.
export LC_ALL=C

# Strip GitHub's per-line prefix from a job log on stdin: everything up to and
# including the FIRST "<ISO timestamp>Z " on the line. It anchors on the
# timestamp rather than a token count, because a log line may carry a job and
# step prefix before "<timestamp> " and spaces inside that prefix break any
# field-count assumption. It takes the FIRST timestamp, not the last (a greedy
# "^.*<timestamp> " did): a row's advisory title is third-party text and may
# hold a timestamp of its own, and a greedy strip ate the row up to it, CVE id
# included, so a real finding was reported as "no CVE findings". awk's match()
# finds the leftmost match; intervals are spelled out for every awk build.
strip_log_prefix() {
  awk '{
    if (match($0, /[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9:.]+Z /))
      $0 = substr($0, RSTART + RLENGTH)
    print
  }'
}

# Trivy's own log lines ("<ISO timestamp><TAB><LEVEL><TAB>message"). They can
# name a CVE ("skipping CVE-..."), but they are not finding rows (issue #591).
trivy_log_re="^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(Z|[+-][0-9:]+)"$'\t'"(DEBUG|INFO|WARN|ERROR|FATAL)"$'\t'

# The scanner lines out of a log or a findings file (stdin): CVE and GHSA rows
# and trivy's "Total: N" lines, without trivy's own log lines, de-duplicated
# and NOT capped (the count must see every row; see cap_lines for the body).
# GitHub echoes run-block source into a job log prefixed with an escape
# sequence containing 36;1m; those lines are never taken as output.
#
# $1 is "log" (a GitHub job log) or "file" (raw scanner output, FINDINGS_FILE).
# Only a job log has the "<timestamp> " prefix GitHub puts on every line, so
# only "log" strips it (strip_log_prefix): on raw scanner output a strip would
# eat a row up to any ISO timestamp INSIDE it, CVE id included (issue #591).
extract_findings() {
  if [ "${1:-log}" = file ]; then
    grep -vF '36;1m' \
      | grep -E 'CVE-[0-9]|GHSA-|Total: [0-9]' \
      | grep -vE "${trivy_log_re}" \
      | grep -v '^[[:space:]]*#' \
      | sort -u || true
  else
    grep -vF '36;1m' \
      | grep -E 'CVE-[0-9]|GHSA-|Total: [0-9]' \
      | strip_log_prefix \
      | grep -vE "${trivy_log_re}" \
      | grep -v '^[[:space:]]*#' \
      | sort -u || true
  fi
}

# The first 40 extracted lines for the issue body, plus a marker line when
# more were cut, so a long list is never shown as if it were complete.
cap_lines() {
  awk -v max=40 '
    { n++; if (n <= max) print; else if (n == max + 1) print "... truncated - see the run log" }
  '
}

# How many findings are among extracted scanner lines on stdin: the number of
# DISTINCT advisory ids (CVE-YYYY-N or GHSA-xxxx-xxxx-xxxx), so a GHSA row and
# its advisory-URL continuation line, or a row repeated across architectures,
# count once (issue #591). A "Total:" line names no id and is not a finding. A
# title that names a further advisory id counts it: the id is all there is to
# go on. Both the title count and the FINDINGS_FILE "no finding rows" decision
# use this one rule.
count_rows() {
  { grep -oE 'CVE-[0-9]{4}-[0-9]+|GHSA(-[0-9a-z]{4}){3}' || true; } \
    | sort -u | awk 'END { print NR }'
}

MODE="${1:?usage: publish-failure-issue.sh <open|close> <image> <run-url> [run-id]}"
IMAGE="${2:?missing image name}"
RUN_URL="${3:-}"
RUN_ID="${4:-}"
REPO="${GH_REPO:-${GITHUB_REPOSITORY:-}}"

[ -n "$REPO" ] || { echo "::error::GH_REPO or GITHUB_REPOSITORY must be set" >&2; exit 1; }

# Title carries a count that changes between runs, so the existing issue is
# found by its stable prefix rather than an exact match.
prefix="${IMAGE}: publish blocked"

# A re-run of an OLD tag cannot be made to pass: the workflow checks out the
# tag's tree, so it runs whatever guard scripts existed then, not the ones on
# main. Opening an issue for that misreports a healthy image as blocked - which
# happened: issue #468 claimed fips-base was blocked while its published image
# measured clean on both arches, because someone re-ran a tag predating the fix.
#
# If every gate script in the tag's tree is an ancestor state of main's - i.e.
# main has changed them since - the failure is explained by the tag being stale
# and is not evidence about the current image. Skipped only for "open"; closing
# is always safe.
# Compared against MAIN_REF, not HEAD: this job checks out the tag's tree, so
# HEAD *is* the tag and a self-comparison would always be empty.
if [ "$MODE" = open ] && [ -n "${TAG_SHA:-}" ] && [ -n "${MAIN_REF:-}" ] \
   && git rev-parse --verify --quiet "$MAIN_REF" >/dev/null 2>&1; then
  stale_guards=""
  for guard in $(git ls-tree -r --name-only "$MAIN_REF" -- scripts 2>/dev/null \
                 | grep -E '^scripts/(check-.*\.sh|harden-.*\.(py|js))$'); do
    if ! git diff --quiet "${TAG_SHA}" "${MAIN_REF}" -- "$guard" 2>/dev/null; then
      stale_guards="${stale_guards} ${guard}"
    fi
  done
  if [ -n "$stale_guards" ]; then
    echo "skipping issue for ${IMAGE}: the tag's gate scripts differ from ${MAIN_REF} (${stale_guards# })"
    echo "a re-run of a stale tag runs the old guards and cannot pass; this is not evidence about the published image"
    exit 0
  fi
fi

existing="$(gh issue list --repo "$REPO" --state open --limit 100 \
  --json number,title --jq "[.[] | select(.title | startswith(\"${prefix}\"))] | .[0].number // empty" 2>/dev/null || true)"

case "$MODE" in
  close)
    if [ -n "$existing" ]; then
      gh issue close "$existing" --repo "$REPO" \
        --comment "Resolved: ${IMAGE} published successfully. ${RUN_URL}" >/dev/null
      echo "closed issue #${existing} for ${IMAGE}"
    else
      echo "no open publish-blocked issue for ${IMAGE}; nothing to close"
    fi
    ;;
  open)
    findings=""
    gate_errors=""
    # What goes inside the fence, and whether the file had no finding rows.
    report=""
    no_rows=""
    findings_file="${FINDINGS_FILE:-}"
    if [ -n "$findings_file" ] && { [ ! -f "$findings_file" ] || [ ! -r "$findings_file" ]; }; then
      echo "warning: FINDINGS_FILE ${findings_file} is not a readable regular file; falling back to the run id" >&2
      findings_file=""
    fi
    if [ -n "$findings_file" ]; then
      # The caller's own scanner output: see "Where the findings come from"
      # and "What the issue shows". The count comes from the finding rows.
      findings="$(extract_findings file < "$findings_file")"
      if [ "$(printf '%s\n' "$findings" | count_rows)" -gt 0 ]; then
        # trivy's table from its first "Total:" line on, as printed; the cap
        # is applied inside awk so no reader closes the pipe early. LC_ALL=C:
        # byte semantics, so a byte that is not valid UTF-8 cannot stop awk.
        report="$(LC_ALL=C awk -v max=60 '
          !found && /Total: [0-9]/ { found = 1 }
          found {
            n++
            if (n <= max) print
            else if (n == max + 1) print "... truncated - see the run log"
          }
        ' "$findings_file")"
        # Finding rows but no "Total:" line: show the rows, not an empty block.
        [ -n "$report" ] || report="$(printf '%s\n' "$findings" | cap_lines)"
      else
        no_rows=1
        echo "warning: FINDINGS_FILE ${findings_file} has no finding rows; the issue shows its last 20 lines" >&2
        report="$(tail -n 20 "$findings_file")"
      fi
    elif [ -n "$RUN_ID" ]; then
      # Pull the gate's own table out of the failed jobs rather than re-scanning,
      # so the issue shows exactly what blocked it.
      #
      # Read each FAILED JOB's log, not the run's. This script runs as a job of
      # the very run it reports on, and gh refuses a run's logs until the whole
      # run has completed - "run <id> is still in progress; logs will be
      # available when it is complete" - whereas a job's log is available as
      # soon as that job has finished, which a failed publish job has. The run
      # form was used before and its error was discarded, so every issue filed
      # from here said "could not extract the finding table" and was titled
      # "no CVE findings", including one for a HIGH CVE. Errors now reach the
      # job log instead of /dev/null; the issue is still filed if they occur.
      logs=""
      # --paginate: a run's jobs are listed 100 per page.
      job_ids="$(gh api --paginate "repos/${REPO}/actions/runs/${RUN_ID}/jobs?per_page=100" \
        --jq '.jobs[] | select(.conclusion == "failure") | .id' || true)"
      for job_id in ${job_ids}; do
        # A finished job's log is normally served at once; retry briefly in
        # case it is not yet, rather than filing an issue with nothing in it.
        job_log=""
        for attempt in 1 2 3; do
          job_log="$(gh api "repos/${REPO}/actions/jobs/${job_id}/logs")" && break
          job_log=""
          [ "${attempt}" -lt 3 ] && sleep "${LOG_RETRY_DELAY_SECONDS:-10}"
        done
        [ -n "${job_log}" ] || echo "warning: could not read the log of job ${job_id}" >&2
        logs+="${job_log}"$'\n'
      done
      [ -n "${job_ids}" ] || echo "warning: no failed job found in run ${RUN_ID}" >&2

      # Keep only the FAILED STEPS of those jobs. A job log holds every step:
      # each opens with a "##[group]Run" line (an action's inner steps with
      # "##[start-action"), and the post-job steps follow "Post job cleanup.".
      # The steps that failed are the ones with an "##[error]" line in them.
      # Anything another step printed - including a scanner table that found
      # nothing blocking - is not what blocked the publish and is not counted.
      # GitHub echoes run-block source into the log prefixed with an escape
      # sequence containing 36;1m; those lines are never taken as output.
      failed_steps="$(printf '%s\n' "$logs" | awk '
        / ##\[group\]Run | ##\[start-action |Post job cleanup\.$/ {
          if (err) printf "%s", buf
          buf = ""; err = 0
        }
        { buf = buf $0 "\n" }
        /##\[error\]/ && !/36;1m/ { err = 1 }
        END { if (err) printf "%s", buf }
      ')"

      findings="$(printf '%s\n' "$failed_steps" | extract_findings log)"
      # What a failing gate check said, for failures that are not CVEs: from
      # the first "##[error]" of each failed step until the runner's "Process
      # completed with exit code" line that closes it, so the detail printed
      # under an error line is kept with it. That closing line and the log
      # markers carry no information and are dropped; legs that failed
      # identically are reported once.
      gate_errors="$(printf '%s\n' "$failed_steps" \
        | grep -vF '36;1m' \
        | awk '/ ##\[group\]Run | ##\[start-action |Post job cleanup\.$/ { on = 0 }
               /##\[error\]Process completed with exit code/ { on = 0; next }
               /##\[error\]/ { on = 1 }
               on' \
        | grep -vE '##\[(endgroup|end-action|start-action)' \
        | strip_log_prefix \
        | sed -E 's/^##\[error\]//' \
        | awk 'NF && !seen[$0]++' | head -40 || true)"
    fi

    # Only claim a CVE count when there are actually CVEs. A gate can fail for
    # reasons that are not findings at all - a guard that could not inspect the
    # image, a missing structure-test config - and titling those "blocked by 0
    # fixable MEDIUM+ findings" reads as nonsense and buries the real reason.
    # Observed for real: issue #468 said exactly that about a healthy image.
    # Counted from the scanner lines only, before any gate message is added,
    # and from ALL of them: the body below is capped, the count is not.
    count="$(printf '%s\n' "$findings" | count_rows)"
    if [ -z "$no_rows" ] && [ -z "$report" ]; then
      [ -z "$findings" ] || report="$(printf '%s\n' "$findings" | cap_lines)"
      [ -n "$report" ] || report="${gate_errors}"
      [ -n "$report" ] || report="(could not extract the finding table; see the run log)"
    fi
    if [ -n "$no_rows" ]; then
      title="${prefix} - scanner output had no finding rows"
    elif [ "${count:-0}" -gt 0 ]; then
      title="${prefix} by ${count} fixable MEDIUM+ finding(s)"
    else
      title="${prefix} by a failing gate check (no CVE findings)"
    fi

    # Scanner text is untrusted: see the header. Control bytes other than tab
    # and newline are deleted, then the fence is made one backtick longer than
    # the longest backtick run in the text (at least three). Both run with
    # LC_ALL=C: a backtick is one byte, so byte and character runs are equal.
    report="$(printf '%s\n' "$report" | LC_ALL=C tr -d '\000-\010\013-\037\177')"
    longest="$(printf '%s\n' "$report" | LC_ALL=C awk '
      {
        s = $0
        while (match(s, /`+/)) {
          if (RLENGTH > m) m = RLENGTH
          s = substr(s, RSTART + RLENGTH)
        }
      }
      END { print m + 0 }
    ')"
    fence_len=$(( longest + 1 > 3 ? longest + 1 : 3 ))
    fence="$(printf '%*s' "$fence_len" '' | tr ' ' '`')"

    body="$(cat <<BODY
\`${IMAGE}\` failed its publish gate, so the published \`:latest\` is **stale**
and still serving the previous build. Consumers pulling it will keep seeing
whatever that build contains.

Run: ${RUN_URL}

### What the gate reported

${fence}
${report}
${fence}

### What to do

Fix the finding at source in the image, not with an ignore entry - a
suppression never reaches downstream consumers, who scan with their own tools.
This issue closes automatically on the next successful publish of
\`${IMAGE}\`.
BODY
)"

    if [ -n "$existing" ]; then
      gh issue edit "$existing" --repo "$REPO" --title "$title" --body "$body" >/dev/null
      echo "updated issue #${existing} for ${IMAGE}"
    else
      gh issue create --repo "$REPO" --title "$title" --body "$body" >/dev/null
      echo "opened a publish-blocked issue for ${IMAGE}"
    fi
    ;;
  *)
    echo "::error::unknown mode '${MODE}' (expected open or close)" >&2
    exit 2
    ;;
esac
