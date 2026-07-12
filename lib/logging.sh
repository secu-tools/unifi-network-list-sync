#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Per-run log files for sync_lists.sh, configured via config/logging.json (see
# lib/validate.sh for the schema). Falls back to built-in defaults if that
# file is missing - logging is off by default (enabled: false), so a
# missing logging.json means sync_lists.sh just writes to stdout/stderr as
# usual. Each run gets its own timestamped file (<prefix>_<YYYYMMDD-HHMMSS>.log);
# older files beyond keep_runs are deleted. The YYYYMMDD-HHMMSS timestamp
# format is used because it sorts alphabetically in the same order as
# chronologically, and avoids characters (like ":") that aren't safe in
# filenames on Windows/NTFS.

_LOGGING_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_LOGGING_LIB_DIR/shell_compat.sh"

_logging_defaults() {
  LOG_ENABLED="false"
  LOG_DIR="logs"
  LOG_FILE_PREFIX="update"
  LOG_KEEP_RUNS=30
}

# logging_load <logging_config_file>
logging_load() {
  local config_file="$1"
  _logging_defaults
  if [[ -f "$config_file" ]]; then
    LOG_ENABLED=$(jq -r '.enabled // false' "$config_file" 2>/dev/null)
    LOG_DIR=$(jq -r '.log_dir // "logs"' "$config_file" 2>/dev/null)
    LOG_FILE_PREFIX=$(jq -r '.log_file_prefix // "update"' "$config_file" 2>/dev/null)
    LOG_KEEP_RUNS=$(jq -r '.keep_runs // 30' "$config_file" 2>/dev/null)
  fi
  # Defense in depth, even if the caller skipped validate_logging_json:
  # never let a malformed prefix reach the find -name pattern that feeds
  # rm in logging_prune (e.g. a "*" would match and delete other logs),
  # and never let a non-numeric keep_runs reach arithmetic.
  if [[ "$LOG_ENABLED" != "true" && "$LOG_ENABLED" != "false" ]]; then
    echo "[WARN] Ignoring invalid enabled value in $config_file; using default false" >&2
    LOG_ENABLED="false"
  fi
  if ! [[ "$LOG_FILE_PREFIX" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "[WARN] Ignoring invalid log_file_prefix in $config_file; using default 'update'" >&2
    LOG_FILE_PREFIX="update"
  fi
  if ! [[ "$LOG_KEEP_RUNS" =~ ^[0-9]+$ ]]; then
    echo "[WARN] Ignoring invalid keep_runs in $config_file; using default 30" >&2
    LOG_KEEP_RUNS=30
  fi
  if [[ -z "$LOG_DIR" || "$LOG_DIR" == *$'\n'* ]]; then
    echo "[WARN] Ignoring invalid log_dir in $config_file; using default 'logs'" >&2
    LOG_DIR="logs"
  fi
}

# logging_prune <dir> <prefix> <keep>
# Deletes the oldest "<prefix>_*.log" files in <dir> so that, once one more
# such file is added (the current run's), at most <keep> remain in total.
# <keep> <= 0 means keep no history at all beyond the current run.
logging_prune() {
  local dir="$1" prefix="$2" keep="$3"
  local files_list f
  files_list=$(find "$dir" -maxdepth 1 -type f -name "${prefix}_*.log" 2>/dev/null | sort)
  [[ -z "$files_list" ]] && return 0

  local -a files=()
  while IFS= read -r f; do
    [[ -n "$f" ]] && files+=("$f")
  done <<<"$files_list"

  local total=${#files[@]}
  local room=0
  (( keep > 0 )) && room=$(( keep - 1 ))
  local to_delete=$(( total - room ))
  (( to_delete > total )) && to_delete=$total
  (( to_delete < 1 )) && return 0

  local i
  for (( i = 0; i < to_delete; i++ )); do
    rm -f "${files[$i]}"
  done
}

# logging_new_run_path <root_dir> <logging_config_file>
# Loads settings, ensures the log directory exists, prunes old run logs
# down to keep_runs - 1 (making room for this run's), and prints the
# absolute path of a new, timestamped log file for this run.
logging_new_run_path() {
  local root_dir="$1" config_file="$2"
  logging_load "$config_file"

  local dir="$LOG_DIR"
  [[ "$dir" = /* ]] || dir="$root_dir/$dir"
  mkdir -p "$dir"

  logging_prune "$dir" "$LOG_FILE_PREFIX" "$LOG_KEEP_RUNS"

  local timestamp
  timestamp=$(date +%Y%m%d-%H%M%S)
  echo "$dir/${LOG_FILE_PREFIX}_${timestamp}.log"
}
