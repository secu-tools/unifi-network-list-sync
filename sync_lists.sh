#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Syncs every blocklist/allowlist defined in config/lists.json (see the
# docs/examples/lists.*.example.json templates for the shape) into UniFi
# firewall groups, for every site configured in config/sites/*.json. Point
# cron/Task Scheduler at this script.
#
# Usage: ./sync_lists.sh [site_name] [--force]
#   site_name: "name" of a site from config/sites/*.json (e.g. "Main Site").
#              Syncs every configured site if omitted - this is what you
#              want for a scheduled run (see "Scheduling" in README.md).
#   --force:   ignore config/.lists_state.json entirely - re-fetch
#              every list unconditionally and re-push it to every site
#              even if nothing changed. Use this once after adding a new
#              site (see "Configuration" in README.md), or any time you
#              want to force a full re-sync. The resulting state is still
#              recorded, so the next normal run resumes the usual
#              skip-if-unchanged behavior from there.
#
# Exits non-zero if any site or list failed to sync, so schedulers (cron,
# Task Scheduler) can detect a bad run. A run-lock prevents two instances
# (e.g. a manual run overlapping a cron run) from writing to the same site
# config files at once.
#
# If config/logging.json sets "enabled": true, this run's output is also
# written to its own timestamped log file (see lib/logging.sh and the
# Logging section in README.md). Logging is off by default - a missing
# logging.json, or one without "enabled", means output only goes to
# stdout/stderr.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$SCRIPT_DIR/lib/shell_compat.sh"
source "$SCRIPT_DIR/lib/deps.sh"
source "$SCRIPT_DIR/lib/permissions.sh"
source "$SCRIPT_DIR/lib/git_verify.sh"
source "$SCRIPT_DIR/lib/config.sh"
source "$SCRIPT_DIR/lib/unifi_api.sh"
source "$SCRIPT_DIR/lib/list_sync.sh"
source "$SCRIPT_DIR/lib/lock.sh"
source "$SCRIPT_DIR/lib/logging.sh"

check_dependencies
check_permissions "$SCRIPT_DIR"
check_git_integrity "$SCRIPT_DIR"

if ! _parse_sync_args "$@"; then
  exit 1
fi
SITE_NAME="$_PARSED_SITE_NAME"
FORCE="$_PARSED_FORCE"

LOGGING_FILE="$SCRIPT_DIR/config/logging.json"
# Fail fast on a broken logging config instead of logging into the wrong
# place (lib/logging.sh additionally falls back to safe defaults on any
# individual bad value, as defense in depth).
validate_logging_json "$LOGGING_FILE" || exit 1

LOCK_DIR="$SCRIPT_DIR/.sync_lists.lock"
if ! acquire_lock "$LOCK_DIR"; then
  echo "[ERROR] Another sync run appears to be in progress (lock: $LOCK_DIR). If you are sure it is not, delete that directory and re-run." >&2
  exit 1
fi

# All temp files this run creates (downloads, processed lists, chunk dirs,
# curl auth files) go into one run-scoped directory that is removed on ANY
# exit - normal, error, or interrupt - so repeated scheduled runs can't
# slowly fill /tmp. Nothing under here is ever meant to survive past this
# run - see lib/list_state.sh for the (much smaller) state that does.
RUN_TMP_DIR=$(mktemp -d)
export TMPDIR="$RUN_TMP_DIR"
trap 'rm -rf "$RUN_TMP_DIR"; release_lock "$LOCK_DIR"' EXIT

# Where this run's processed list content and per-category raw downloads
# live - both are read-only (chmod 444) once written, and both disappear
# with RUN_TMP_DIR at exit; nothing here is ever read by a later run.
CONTENT_DIR="$RUN_TMP_DIR/lists"
RAW_DIR="$RUN_TMP_DIR/raw"
mkdir -p "$CONTENT_DIR" "$RAW_DIR"

# The only thing that survives between runs: HTTP validators (Last-
# Modified/ETag) and a content hash per category, so a later run can tell
# "did this change" without keeping any actual list content around - see
# lib/list_state.sh.
STATE_FILE="$SCRIPT_DIR/config/.lists_state.json"

SITES_DIR="$SCRIPT_DIR/config/sites"
LISTS_FILE="$SCRIPT_DIR/config/lists.json"
config_require_sites_dir "$SITES_DIR"
config_require_lists_file "$LISTS_FILE"

# Runs the actual sync, printing progress/errors to stdout/stderr as it
# goes. Kept as its own function so it can be run either directly, or
# wrapped in the tee-to-logfile pipeline below - a pipeline's left-hand
# side runs in a subshell, so its exit status isn't otherwise visible to
# the caller.
_run_sync() {
  local lists_json list_count failures=0 matched_site=0
  local site site_name i entry

  # Phase counter for the "=== [... (n/total)] ===" headers below: phase 1
  # is always the once-per-run fetch pass, then one phase per site this
  # run will actually touch - just the one named site if SITE_NAME was
  # given, every configured site otherwise - so the count in the header
  # matches what actually prints, not every site that merely exists.
  local total_sites total_phases site_phase=1
  if [[ -n "$SITE_NAME" ]]; then
    total_sites=1
  else
    total_sites=$(list_sites "$SITES_DIR" | wc -l | tr -d '[:space:]')
  fi
  total_phases=$((total_sites + 1))

  lists_json=$(jq -c '.lists' "$LISTS_FILE")
  list_count=$(jq 'length' <<<"$lists_json")

  # Drop state for any category no longer referenced by lists.json, so the
  # state file doesn't grow unbounded as sources are added/removed.
  list_state_prune_orphans "$STATE_FILE" "$(jq -r '.[].category' <<<"$lists_json")"

  # Parse every list entry's fields ONCE, up front, rather than once per
  # (site, entry) pair inside the site loop - with several sites, that
  # repeated jq parsing was pure duplicated work (8 jq calls per entry per
  # site, for values that never change between sites).
  local -a e_display=() e_category=() e_template=() e_gtype=() e_min=() e_url=() e_preprocess=() e_jsonpath=() e_autoexpand=() e_verifycert=()
  for (( i = 0; i < list_count; i++ )); do
    entry=$(jq -c ".[$i]" <<<"$lists_json")
    e_display+=("$(jq -r '.display_name' <<<"$entry")")
    e_category+=("$(jq -r '.category' <<<"$entry")")
    e_template+=("$(jq -r '.name_template' <<<"$entry")")
    e_gtype+=("$(jq -r '.group_type' <<<"$entry")")
    e_min+=("$(jq -r '.min_groups' <<<"$entry")")
    e_url+=("$(jq -r '.url' <<<"$entry")")
    e_preprocess+=("$(jq -r '.preprocess // "cat"' <<<"$entry")")
    e_jsonpath+=("$(jq -r '.json_path // ""' <<<"$entry")")
    e_autoexpand+=("$(jq -r 'if has("auto_expand_groups") then (.auto_expand_groups | tostring) else "false" end' <<<"$entry")")
    # Not ".verify_cert // true": jq's "//" falls through to the
    # right-hand side for a JSON `false` too, same as null/missing (see
    # lib/config.sh's site_auto_expand_groups for the same gotcha) - that
    # would silently turn an explicit "verify_cert": false back into
    # "true" here.
    e_verifycert+=("$(jq -r 'if has("verify_cert") then .verify_cert else true end' <<<"$entry")")
  done

  # Fetch + process every category ONCE, before touching any site - not
  # once per (site, category) as before. A category whose source hasn't
  # actually changed since the last run is skipped entirely here (no
  # extraction, no site will be touched for it below); one that failed to
  # fetch is also skipped for every site, counted as a single failure
  # rather than once per site.
  echo "=== [Fetching lists (1/$total_phases)] ==="

  local -a e_outcome=() e_file=()
  for (( i = 0; i < list_count; i++ )); do
    echo "-- ${e_display[$i]} --"
    local out_file rc=0
    out_file="$CONTENT_DIR/$(printf '%03d' "$i").list"
    fetch_category_content "${e_category[$i]}" "${e_url[$i]}" "${e_preprocess[$i]}" "${e_jsonpath[$i]}" \
      "$STATE_FILE" "$FORCE" "$out_file" "$RAW_DIR" "${e_verifycert[$i]}" || rc=$?
    case "$rc" in
      0)
        echo "  fetched and processed"
        e_outcome+=("changed")
        e_file+=("$out_file")
        ;;
      2)
        echo "  unchanged since last check - skipping apply"
        e_outcome+=("unchanged")
        e_file+=("")
        ;;
      *)
        e_outcome+=("failed")
        e_file+=("")
        failures=$((failures + 1))
        ;;
    esac
  done

  while IFS= read -r site; do
    site_name=$(jq -r '.name' <<<"$site")
    if [[ -n "$SITE_NAME" && "$site_name" != "$SITE_NAME" ]]; then
      continue
    fi
    matched_site=1
    site_phase=$((site_phase + 1))
    echo "=== [Site: $site_name ($site_phase/$total_phases)] ==="

    site=$(resolve_site "$site") || {
      echo "[ERROR] Skipping site $site_name" >&2
      failures=$((failures + 1))
      continue
    }

    for (( i = 0; i < list_count; i++ )); do
      [[ "${e_outcome[$i]}" == "changed" ]] || continue
      echo "-- ${e_display[$i]} --"
      sync_list_category "$site" "${e_category[$i]}" "${e_template[$i]}" "${e_gtype[$i]}" "${e_min[$i]}" "${e_file[$i]}" "${e_autoexpand[$i]}" \
        || failures=$((failures + 1))
    done
  done < <(list_sites "$SITES_DIR")

  if [[ -n "$SITE_NAME" && "$matched_site" -eq 0 ]]; then
    echo "[ERROR] No site named \"$SITE_NAME\" found in $SITES_DIR" >&2
    failures=$((failures + 1))
  fi

  if (( failures > 0 )); then
    echo "[WARN] $failures list/site sync(s) failed this run - see messages above." >&2
    return 1
  fi
  return 0
}

logging_load "$LOGGING_FILE"

if [[ "$LOG_ENABLED" == "true" ]]; then
  LOG_FILE=$(logging_new_run_path "$SCRIPT_DIR" "$LOGGING_FILE")

  # The left side of the tee pipeline runs in a subshell, so _run_sync's
  # exit status is smuggled out through a temp file rather than a variable.
  # ("run_rc" rather than "status": "status" is a read-only special in zsh.)
  STATUS_FILE=$(mktemp)
  {
    echo "===== Sync run started: $(date '+%Y-%m-%d %H:%M:%S %z') ====="
    _run_sync
    echo "$?" > "$STATUS_FILE"
    echo "===== Sync run finished: $(date '+%Y-%m-%d %H:%M:%S %z') ====="
  } 2>&1 | tee "$LOG_FILE"

  run_rc=$(cat "$STATUS_FILE" 2>/dev/null || echo 1)
  rm -f "$STATUS_FILE"
  [[ "$run_rc" =~ ^[0-9]+$ ]] || run_rc=1
  exit "$run_rc"
fi

_run_sync
exit $?
