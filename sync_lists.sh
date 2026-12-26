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
#   --force:   ignore config/.lists_state.json - re-fetch and re-push
#              everything even if nothing changed. Use once after adding
#              a new site, or to force a full re-sync.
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

# Every temp file this run creates (downloads, chunks, curl auth files)
# lives in one run-scoped directory, removed on ANY exit so scheduled
# runs can't slowly fill /tmp.
RUN_TMP_DIR=$(mktemp -d)
export TMPDIR="$RUN_TMP_DIR"
trap 'rm -rf "$RUN_TMP_DIR"; release_lock "$LOCK_DIR"' EXIT
# An untrapped INT/TERM/HUP kills the shell WITHOUT running the EXIT trap
# (leaving the temp dir and the lock behind until the next run reclaims
# it) - turn them into a normal exit so cleanup always runs.
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

# This run's processed lists and raw downloads - read-only once written,
# gone with RUN_TMP_DIR at exit.
CONTENT_DIR="$RUN_TMP_DIR/lists"
RAW_DIR="$RUN_TMP_DIR/raw"
mkdir -p "$CONTENT_DIR" "$RAW_DIR"

# The only thing that survives between runs - see lib/list_state.sh.
STATE_FILE="$SCRIPT_DIR/config/.lists_state.json"

SITES_DIR="$SCRIPT_DIR/config/sites"
LISTS_FILE="$SCRIPT_DIR/config/lists.json"
config_require_sites_dir "$SITES_DIR"
config_require_lists_file "$LISTS_FILE"

# Runs the actual sync. Its own function so it can run directly or
# wrapped in the tee-to-logfile pipeline below.
_run_sync() {
  local lists_json list_count failures=0
  local site site_name i entry

  # Work out which sites this run covers before fetching anything. A site
  # file list_sites had to skip is a failed site, unless the run was
  # limited to another one.
  local sites site_file_count total_sites
  sites=$(list_sites "$SITES_DIR")
  site_file_count=$(_config_site_files "$SITES_DIR" | wc -l)
  total_sites=$(jq -n --arg name "$SITE_NAME" \
    '[inputs | select($name == "" or .name == $name)] | length' <<<"$sites")
  if (( total_sites == 0 )); then
    if [[ -n "$SITE_NAME" ]]; then
      echo "[ERROR] No site named \"$SITE_NAME\" found in $SITES_DIR" >&2
    else
      echo "[ERROR] No valid site config in $SITES_DIR" >&2
    fi
    return 1
  fi
  [[ -z "$SITE_NAME" ]] && failures=$(( site_file_count - total_sites ))

  # Phase counter for the "=== [... (n/total)] ===" headers: the fetch
  # pass, then one phase per site this run actually touches.
  local total_phases=$((total_sites + 1)) site_phase=1

  lists_json=$(jq -c '.lists' "$LISTS_FILE")
  list_count=$(jq 'length' <<<"$lists_json")

  # Drop state for any category no longer referenced by lists.json, so the
  # state file doesn't grow unbounded as sources are added/removed.
  list_state_prune_orphans "$STATE_FILE" "$(jq -r '.[].category' <<<"$lists_json")"

  # Fetching updates a run-scoped copy of the state. "Unchanged" on the
  # next run must mean that every site already has the content, so a changed
  # category loses its real entry before the first push and only gets the
  # new one back once all sites are done (see the end of this function). A
  # run that fails or is killed in between is simply redone by the next one.
  local work_state="$RUN_TMP_DIR/lists_state.json"
  [[ -f "$STATE_FILE" ]] && cp "$STATE_FILE" "$work_state"

  # Parse every list entry's fields once, up front - they never change
  # between sites.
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
    # Not "//": jq's "//" treats a JSON false like null/missing (see
    # _unifi_site_vars in lib/unifi_api.sh).
    e_verifycert+=("$(jq -r 'if .verify_cert == null then true else .verify_cert end' <<<"$entry")")
  done

  # Fetch + process every category once, before touching any site. An
  # unchanged category is skipped entirely below; a failed one is skipped
  # for every site and counted as a single failure.
  echo "=== [Fetching lists (1/$total_phases)] ==="

  # e_settled: this content is what every site got last time (a --force
  # re-push), so even a run limited to one site may record it again.
  local -a e_outcome=() e_file=() e_settled=() e_pushed=()
  for (( i = 0; i < list_count; i++ )); do
    echo "-- ${e_display[$i]} --"
    local out_file rc=0
    out_file="$CONTENT_DIR/$(printf '%03d' "$i").list"
    fetch_category_content "${e_category[$i]}" "${e_url[$i]}" "${e_preprocess[$i]}" "${e_jsonpath[$i]}" \
      "$work_state" "$FORCE" "$out_file" "$RAW_DIR" "${e_verifycert[$i]}" || rc=$?
    e_pushed+=(1)
    if [[ "$(list_state_content_hash "$STATE_FILE" "${e_category[$i]}")" \
          == "$(list_state_content_hash "$work_state" "${e_category[$i]}")" ]]; then
      e_settled+=(1)
    else
      e_settled+=(0)
    fi
    case "$rc" in
      0)
        list_state_delete_entry "$STATE_FILE" "${e_category[$i]}"
        echo "  fetched and processed"
        e_outcome+=("changed")
        e_file+=("$out_file")
        ;;
      2)
        list_state_copy_entry "$work_state" "$STATE_FILE" "${e_category[$i]}"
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

  local unreached_sites=0
  while IFS= read -r site; do
    site_name=$(jq -r '.name' <<<"$site")
    if [[ -n "$SITE_NAME" && "$site_name" != "$SITE_NAME" ]]; then
      continue
    fi
    site_phase=$((site_phase + 1))
    echo "=== [Site: $site_name ($site_phase/$total_phases)] ==="

    site=$(resolve_site "$site") || {
      echo "[ERROR] Skipping site $site_name" >&2
      failures=$((failures + 1))
      unreached_sites=1
      continue
    }

    for (( i = 0; i < list_count; i++ )); do
      [[ "${e_outcome[$i]}" == "changed" ]] || continue
      echo "-- ${e_display[$i]} --"
      sync_list_category "$site" "${e_category[$i]}" "${e_template[$i]}" "${e_gtype[$i]}" "${e_min[$i]}" "${e_file[$i]}" "${e_autoexpand[$i]}" \
        || { failures=$((failures + 1)); e_pushed[$i]=0; }
    done
  done <<<"$sites"

  # Record what is now in place everywhere (see work_state above).
  for (( i = 0; i < list_count; i++ )); do
    [[ "${e_outcome[$i]}" == "changed" && "${e_pushed[$i]}" == 1 ]] || continue
    (( unreached_sites == 0 )) || continue
    if (( total_sites == site_file_count )) || [[ "${e_settled[$i]}" == 1 ]]; then
      list_state_copy_entry "$work_state" "$STATE_FILE" "${e_category[$i]}"
    fi
  done

  if (( failures > 0 )); then
    echo "[WARN] $failures list/site sync(s) failed this run - see messages above." >&2
    return 1
  fi
  return 0
}

logging_load "$LOGGING_FILE"

if [[ "$LOG_ENABLED" == "true" ]]; then
  LOG_FILE=$(logging_new_run_path "$SCRIPT_DIR" "$LOGGING_FILE")

  # The left side of the tee pipeline is a subshell, so _run_sync's exit
  # status comes out through a temp file. ("run_rc", not "status" - a
  # read-only special in zsh.)
  STATUS_FILE="$RUN_TMP_DIR/status"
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
