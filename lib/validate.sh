#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Validation for this project's JSON config files. Every function prints a
# specific, actionable error to stderr and returns non-zero on failure, so a
# bad config fails fast instead of surfacing as a confusing "null" deep
# inside jq/curl later on.
#
# Beyond type checks, several fields are also validated against strict
# character sets because of where their values end up:
#   - host / unifi_site / group ids are spliced into curl URLs
#   - api_key is written into a curl config file (see lib/unifi_api.sh)
#   - log_file_prefix is used in a find -name pattern that feeds rm
#   - preprocess is executed as a shell pipeline (allowlisted, see below)

_VALIDATE_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_VALIDATE_LIB_DIR/shell_compat.sh"

# _validate_is_jq_error <captured-jq-output>
# True if the given string is jq's own diagnostic output (e.g.
# "jq: parse error: Invalid literal at line 1, column 7") rather than one of
# this file's own validation messages. Needed because some jq builds (seen
# on UniFi OS) print that message to stderr for malformed JSON but still
# exit 0, so the exit status alone cannot be used to detect it. Safe because
# none of this file's own messages are ever written to start with "jq: ".
_validate_is_jq_error() {
  case "$1" in
    "jq: "*) return 0 ;;
    *) return 1 ;;
  esac
}

# Commands permitted inside a lists.json "preprocess" pipeline. This is a
# deliberate allowlist of simple text filters that cannot execute other
# programs. Notably excluded: awk and sed (both can spawn arbitrary
# commands), sort (--compress-program runs a program), xargs, and find.
_PREPROCESS_ALLOWED_COMMANDS=(cat cut grep tr head tail)

# validate_preprocess_pipeline <pipeline_string>
# Checks that a preprocess pipeline is safe to execute: only plain text
# characters (no shell metacharacters such as ; & $ ` > < ( ) = \ ),
# and every pipe-separated segment must start with a command from the
# allowlist above. On failure prints a short reason to STDOUT (so callers
# can wrap it in their own error format) and returns 1; on success prints
# nothing and returns 0. Used both by validate_lists_json at config time
# and by fetch_list at run time (defense in depth).
validate_preprocess_pipeline() {
  local pipeline="$1"

  if [[ -z "$pipeline" ]]; then
    echo "must be a non-empty command pipeline"
    return 1
  fi

  # Reject embedded newlines/carriage returns up front. The character-set
  # check below is a grep, which anchors ^...$ per line: a multi-line value
  # whose every line is individually in the allowed set would slip through
  # it, and the pipe-splitting allowlist check only reads the first word of
  # each segment - so "cat\ntouch /etc/passwd" would validate as "cat" yet
  # run both commands once eval'd. A pipeline is always a single line, so
  # anything with a newline in it is malformed (or an injection attempt).
  case "$pipeline" in
    *$'\n'*|*$'\r'*)
      echo "must be a single line (contains a newline or carriage return)"
      return 1
      ;;
  esac

  if ! printf '%s' "$pipeline" | LC_ALL=C grep -Eq "^[[:alnum:][:blank:]|'\"./,^_%-]+$"; then
    echo "contains characters outside the allowed set (letters, digits, spaces, and | ' \" . / , ^ _ % -)"
    return 1
  fi

  # Split on "|" without `read -a`, which bash and zsh spell differently.
  local -a segments=()
  local rest="$pipeline"
  while [[ "$rest" == *"|"* ]]; do
    segments+=("${rest%%|*}")
    rest="${rest#*|}"
  done
  segments+=("$rest")

  local seg first _rest cmd ok
  for seg in "${segments[@]}"; do
    first=""
    read -r first _rest <<<"$seg" || true
    ok=0
    for cmd in "${_PREPROCESS_ALLOWED_COMMANDS[@]}"; do
      [[ "$first" == "$cmd" ]] && ok=1
    done
    if (( ! ok )); then
      echo "command '${first:-(empty)}' is not in the allowed set: ${_PREPROCESS_ALLOWED_COMMANDS[*]}"
      return 1
    fi
  done
  return 0
}

# validate_site_json <file>
# Validates a single config/sites/*.json file.
validate_site_json() {
  local file="$1"

  if [[ ! -f "$file" ]]; then
    echo "[ERROR] Site config not found: $file" >&2
    return 1
  fi

  # No separate "jq empty" pre-check for JSON validity: some jq builds (seen
  # on UniFi OS) don't reliably surface a parse error for a filter like
  # "empty" or "." that never has to materialize a value from the (corrupt)
  # input. The field-dereferencing filter below always does have to, so it
  # reliably prints jq's own "jq: parse error: ..." message to stderr for
  # malformed JSON - but on that same jq build the *exit status* still comes
  # back 0, so it cannot be trusted either; _validate_is_jq_error below
  # detects the message text instead (see its comment for more).
  local problems rc=0
  problems=$(jq -r '
    [
      (if (.name? // "" | type != "string" or length == 0) then "name must be a non-empty string" else empty end),
      (if (.host? // "" | type != "string" or test("^https?://[A-Za-z0-9.:_\\[\\]-]+$") | not) then "host must look like https://<host-or-ip>[:port] with no path, trailing slash, whitespace, or unusual characters" else empty end),
      (if (.api_key? // "" | type != "string" or length == 0) then "api_key must be a non-empty string"
       elif (.api_key | test("[\"\\\\[:space:][:cntrl:]]")) then "api_key must not contain whitespace, quotes, backslashes, or control characters"
       else empty end),
      (.verify_cert? as $vc |
        if $vc == null then empty
        elif ($vc | type) == "boolean" then empty
        elif ($vc | type) == "string" and $vc == "system" then empty
        elif ($vc | type) == "string" and ($vc | test("^sha256//[A-Za-z0-9+/]{43}=(;sha256//[A-Za-z0-9+/]{43}=)*$")) then empty
        else "verify_cert must be true, false, \"system\", or one or more \"sha256//<base64>\" certificate pins separated by a semicolon (see README - Certificate verification)"
        end),
      ((.host? // "") as $h | (.verify_cert?) as $vc |
        if ($h | test("^http://")) and ($vc != false) then "cannot verify cert with http - set verify_cert to false, or use https"
        else empty end),
      (if has("auto_expand_groups") and (.auto_expand_groups | type != "boolean") then "auto_expand_groups must be true or false" else empty end),
      (if has("unifi_site") and (.unifi_site | type != "string" or length == 0) then "unifi_site must be a non-empty string when present"
       elif has("unifi_site") and (.unifi_site | test("^[A-Za-z0-9_-]+$") | not) then "unifi_site may only contain letters, digits, hyphens, and underscores"
       else empty end),
      (if has("group_max_members") and (.group_max_members | type != "number" or . <= 0 or . != floor) then "group_max_members must be a positive whole number"
       elif has("group_max_members") and (.group_max_members > 10000) then "group_max_members must be 10000 or less (large firewall groups can destabilize UniFi gateways - see README)"
       else empty end),
      (if has("groups") and (.groups | type != "object") then "groups must be an object" else empty end),
      (if has("groups") and (.groups | type == "object")
          and ([.groups[]?[]? | (.group_id? // "") | select(test("^[0-9a-fA-F]{24}$") | not)] | length > 0)
       then "groups contains an entry whose group_id is not a 24-character hex UniFi id" else empty end)
    ] | .[]
  ' "$file" 2>&1) || rc=$?

  if (( rc != 0 )) || _validate_is_jq_error "$problems"; then
    echo "[ERROR] $file is not valid JSON: $problems" >&2
    return 1
  fi

  if [[ -n "$problems" ]]; then
    echo "[ERROR] Invalid site config $file:" >&2
    while IFS= read -r p; do
      [[ -n "$p" ]] && echo "        - $p" >&2
    done <<<"$problems"
    return 1
  fi

  return 0
}

# validate_logging_json <file>
# Validates config/logging.json. A missing file is not an error here -
# callers fall back to built-in defaults (see lib/logging.sh) - but a
# present-and-broken file is.
validate_logging_json() {
  local file="$1"

  [[ -f "$file" ]] || return 0

  # See validate_site_json and _validate_is_jq_error above: neither the exit
  # status nor the presence of jq's own error message alone can be trusted
  # on every jq build, so both are checked here.
  local problems rc=0
  problems=$(jq -r '
    [
      (if has("enabled") and (.enabled | type != "boolean") then "enabled must be true or false" else empty end),
      (if has("log_dir") and (.log_dir | type != "string" or length == 0) then "log_dir must be a non-empty string"
       elif has("log_dir") and (.log_dir | test("[[:cntrl:]]")) then "log_dir must not contain control characters"
       else empty end),
      (if has("log_file_prefix") and (.log_file_prefix | type != "string" or length == 0) then "log_file_prefix must be a non-empty string"
       elif has("log_file_prefix") and (.log_file_prefix | test("^[A-Za-z0-9._-]+$") | not) then "log_file_prefix may only contain letters, digits, dots, hyphens, and underscores"
       else empty end),
      (if has("keep_runs") and (.keep_runs | type != "number" or . < 0 or . != floor) then "keep_runs must be a whole number >= 0"
       elif has("keep_runs") and (.keep_runs > 10000) then "keep_runs must be 10000 or less"
       else empty end)
    ] | .[]
  ' "$file" 2>&1) || rc=$?

  if (( rc != 0 )) || _validate_is_jq_error "$problems"; then
    echo "[ERROR] $file is not valid JSON: $problems" >&2
    return 1
  fi

  if [[ -n "$problems" ]]; then
    echo "[ERROR] Invalid logging config $file:" >&2
    while IFS= read -r p; do
      [[ -n "$p" ]] && echo "        - $p" >&2
    done <<<"$problems"
    return 1
  fi

  return 0
}

# validate_lists_json <file>
# Validates config/lists.json - the registry of blocklists/allowlists to
# sync (see the docs/examples/lists.*.example.json templates for the
# shape). A missing file is handled by the caller (config_require_lists_file
# exits with a specific message); this only validates a file that exists.
validate_lists_json() {
  local file="$1"

  if [[ ! -f "$file" ]]; then
    echo "[ERROR] Lists config not found: $file" >&2
    return 1
  fi

  # See validate_site_json and _validate_is_jq_error above: neither the exit
  # status nor the presence of jq's own error message alone can be trusted
  # on every jq build, so both are checked here.
  local top_problem rc=0
  top_problem=$(jq -r '
    if (.lists? // null | type != "array") then "lists must be an array" else empty end
  ' "$file" 2>&1) || rc=$?

  if (( rc != 0 )) || _validate_is_jq_error "$top_problem"; then
    echo "[ERROR] $file is not valid JSON: $top_problem" >&2
    return 1
  fi

  if [[ -n "$top_problem" ]]; then
    echo "[ERROR] Invalid lists config $file:" >&2
    echo "        - $top_problem" >&2
    return 1
  fi

  local count i entry_problems all_problems="" preprocess reason
  count=$(jq '.lists | length' "$file")

  for (( i = 0; i < count; i++ )); do
    entry_problems=$(jq -r --argjson i "$i" '
      .lists[$i] as $e |
      [
        (($e.category? // "") as $v |
          if ($v | type) != "string" then "lists[\($i)].category must be a non-empty string"
          elif ($v | length) == 0 then "lists[\($i)].category must be a non-empty string"
          else empty end),
        (($e.display_name? // "") as $v |
          if ($v | type) != "string" then "lists[\($i)].display_name must be a non-empty string"
          elif ($v | length) == 0 then "lists[\($i)].display_name must be a non-empty string"
          else empty end),
        (($e.name_template? // "") as $v |
          if ($v | type) != "string" then "lists[\($i)].name_template must be a non-empty string"
          elif ($v | length) == 0 then "lists[\($i)].name_template must be a non-empty string"
          elif ($v | test("^[A-Za-z0-9 ()&+.,_%-]+$") | not) then "lists[\($i)].name_template contains unsupported characters (allowed: letters, digits, spaces, ( ) & + . , _ % -)"
          elif (($v | [scan("%")] | length) != ($v | [scan("%[ds]")] | length)) or (($v | [scan("%")] | length) > 1) then "lists[\($i)].name_template may contain at most one %d placeholder and no other % directives"
          else empty end),
        (($e.group_type? // "") as $v |
          if ($v != "address-group" and $v != "ipv6-address-group")
          then "lists[\($i)].group_type must be \"address-group\" or \"ipv6-address-group\""
          else empty end),
        (($e.min_groups? // "") as $v |
          if ($v | type) != "number" then "lists[\($i)].min_groups must be a positive whole number"
          elif ($v <= 0 or $v != ($v | floor)) then "lists[\($i)].min_groups must be a positive whole number"
          elif ($v > 64) then "lists[\($i)].min_groups must be 64 or less"
          else empty end),
        (($e.url? // "") as $v |
          if ($v | type) != "string" then "lists[\($i)].url must be a string starting with http:// or https://"
          elif ($v | test("^https?://") | not) then "lists[\($i)].url must be a string starting with http:// or https://"
          elif ($v | test("^https?://[^\"[:space:][:cntrl:]]+$") | not) then "lists[\($i)].url must not contain whitespace, double quotes, or control characters"
          else empty end),
        (($e.verify_cert?) as $vc |
          if $vc == null then empty
          elif ($vc | type) == "boolean" then empty
          elif ($vc | type) == "string" and $vc == "system" then empty
          elif ($vc | type) == "string" and ($vc | test("^sha256//[A-Za-z0-9+/]{43}=(;sha256//[A-Za-z0-9+/]{43}=)*$")) then empty
          else "lists[\($i)].verify_cert must be true, false, \"system\", or one or more \"sha256//<base64>\" certificate pins separated by a semicolon"
          end),
        ((($e.url? // "") | test("^http://")) as $is_http | ($e.verify_cert?) as $vc |
          if $is_http and ($vc != false) then "lists[\($i)] cannot verify cert with http - set verify_cert to false, or use https"
          else empty end),
        (if ($e | has("preprocess")) then
          (($e.preprocess) as $v |
            if ($v | type) != "string" then "lists[\($i)].preprocess must be a non-empty string when present"
            elif ($v | length) == 0 then "lists[\($i)].preprocess must be a non-empty string when present"
            else empty end)
         else empty end),
        (if ($e | has("json_path")) then
          (($e.json_path) as $v |
            if ($v | type) != "string" or ($v | length) == 0 then "lists[\($i)].json_path must be a non-empty string when present"
            elif ($v | test("^[A-Za-z0-9_-]+(\\.[A-Za-z0-9_-]+)*$") | not) then "lists[\($i)].json_path must be dot-separated JSON field names (letters, digits, _ and - only, e.g. \"prefixes.ip_prefix\")"
            else empty end)
         else empty end),
        (if ($e | has("json_path")) and ($e | has("preprocess")) then "lists[\($i)] must not set both json_path and preprocess" else empty end),
        (if ($e | has("auto_expand_groups")) and ($e.auto_expand_groups | type != "boolean") then "lists[\($i)].auto_expand_groups must be true or false" else empty end)
      ] | .[]
    ' "$file" 2>&1)
    [[ -n "$entry_problems" ]] && all_problems="$all_problems$entry_problems"$'\n'

    # The preprocess allowlist check is bash-level (shared with fetch_list),
    # so it runs here in the loop rather than inside the jq program above.
    preprocess=$(jq -r --argjson i "$i" '.lists[$i].preprocess // empty | if type == "string" then . else empty end' "$file")
    if [[ -n "$preprocess" ]]; then
      if ! reason=$(validate_preprocess_pipeline "$preprocess"); then
        all_problems="${all_problems}lists[$i].preprocess $reason"$'\n'
      fi
    fi
  done

  local dup_problem
  dup_problem=$(jq -r '
    (.lists | map(.category)) as $cats |
    if ($cats | unique | length) != ($cats | length) then "lists[].category values must be unique" else empty end
  ' "$file" 2>&1)
  [[ -n "$dup_problem" ]] && all_problems="$all_problems$dup_problem"$'\n'

  # A url shared by more than one category is fetched (and its
  # verify_cert applied) only once per run, then reused for every other
  # category with that same url (see lib/list_sync.sh's in-run memo) - so
  # two entries sharing a url but disagreeing on verify_cert would
  # silently apply whichever one happens to fetch first to both,
  # regardless of what the other actually asked for.
  local shared_url_problem
  shared_url_problem=$(jq -r '
    (.lists | group_by(.url) | .[] | select(length > 1) |
      (map(if has("verify_cert") then .verify_cert else true end) | unique) as $vcs |
      select(($vcs | length) > 1) |
      "lists[] entries sharing url \(.[0].url) must all use the same verify_cert (the fetch is shared once)"
    )
  ' "$file" 2>&1)
  [[ -n "$shared_url_problem" ]] && all_problems="$all_problems$shared_url_problem"$'\n'

  if [[ -n "$all_problems" ]]; then
    echo "[ERROR] Invalid lists config $file:" >&2
    while IFS= read -r p; do
      [[ -n "$p" ]] && echo "        - $p" >&2
    done <<<"$all_problems"
    return 1
  fi

  return 0
}
