#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Persistent per-category sync state (config/.lists_state.json): for each
# lists.json category, the source's url/preprocess/json_path (so an edited
# entry is never compared against a hash computed under different rules),
# the last fetch's Last-Modified/ETag, a content_hash of the last
# processed output, and a timestamp. No list content is ever persisted -
# this file is the entire cross-run footprint. No locking here:
# sync_lists.sh's run lock already ensures one process at a time.

_LIST_STATE_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_LIST_STATE_LIB_DIR/shell_compat.sh"
# _list_state_fetch below needs _verify_cert_curl_opts/_verify_cert_is_off.
source "$_LIST_STATE_LIB_DIR/unifi_api.sh"

# Prints the state JSON object, or "{}" if there is none yet or it is
# unreadable/corrupt (treated the same as "empty state", never fatal).
_list_state_read() {
  local file="$1" out=""
  if [[ -f "$file" ]]; then
    # "|| true": zsh (unlike bash) applies set -e inside $(...), which
    # would abort before the fallback below.
    out=$(jq -c '.' "$file" 2>/dev/null) || true
  fi
  # Empty output is treated as corrupt too: some jq builds (seen on UniFi
  # OS) exit 0 with empty stdout on malformed JSON.
  if [[ -n "$out" ]]; then
    printf '%s' "$out"
  else
    echo '{}'
  fi
}

# Atomically writes the state file (temp file + rename, same pattern as
# lib/config.sh's _site_file_atomic_write), mode 600.
_list_state_write() {
  local file="$1" json="$2" tmp
  tmp=$(mktemp "${file}.XXXXXX")
  printf '%s' "$json" > "$tmp"
  chmod 600 "$tmp" 2>/dev/null || true
  mv "$tmp" "$file"
}

# list_state_set_entry <state_file> <category> <url> <preprocess> <json_path> <last_modified> <etag> <content_hash>
# Writes (or overwrites) one category's recorded state (see file header).
list_state_set_entry() {
  local state_file="$1" category="$2" url="$3" preprocess="$4" json_path="$5"
  local lm="$6" etag="$7" hash="$8"
  local state
  state=$(_list_state_read "$state_file")
  state=$(jq -c --arg c "$category" --arg u "$url" --arg p "$preprocess" --arg jp "$json_path" \
              --arg lm "$lm" --arg etag "$etag" --arg hash "$hash" \
              --arg now "$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null)" \
    '.[$c] = {
       url: $u,
       preprocess: $p,
       json_path: $jp,
       last_modified: (if $lm == "" then null else $lm end),
       etag: (if $etag == "" then null else $etag end),
       content_hash: $hash,
       updated_at: $now
     }' <<<"$state")
  _list_state_write "$state_file" "$state"
}

# list_state_delete_entry <state_file> <category>
# Forgets one category, so the next run fetches and pushes it in full.
list_state_delete_entry() {
  local state_file="$1" category="$2" state
  [[ -f "$state_file" ]] || return 0
  state=$(_list_state_read "$state_file")
  _list_state_write "$state_file" "$(jq -c --arg c "$category" 'del(.[$c])' <<<"$state")"
}

# list_state_copy_entry <from_state_file> <to_state_file> <category>
# Copies one category's entry between state files, replacing whatever the
# destination had for it. Does nothing if the source has no such entry.
list_state_copy_entry() {
  local from="$1" to="$2" category="$3" entry state
  entry=$(_list_state_read "$from" | jq -c --arg c "$category" '.[$c] // empty')
  [[ -z "$entry" ]] && return 0
  state=$(_list_state_read "$to")
  _list_state_write "$to" "$(jq -c --arg c "$category" --argjson e "$entry" '.[$c] = $e' <<<"$state")"
}

# list_state_content_hash <state_file> <category>
# Prints the recorded content hash, or nothing if there is none.
list_state_content_hash() {
  _list_state_read "$1" | jq -r --arg c "$2" '.[$c].content_hash // empty'
}

# list_state_prune_orphans <state_file> <valid_categories_newline_separated>
# Removes state entries for any category no longer defined in the current
# config/lists.json, so the file does not grow unbounded as categories are
# added, removed, or renamed over time.
list_state_prune_orphans() {
  local state_file="$1" valid_categories
  valid_categories=$(tr -d '\r' <<<"$2")
  [[ -f "$state_file" ]] || return 0

  local state cat
  state=$(_list_state_read "$state_file")

  while IFS= read -r cat; do
    cat=$(_list_state_strip_cr "$cat")
    [[ -z "$cat" ]] && continue
    if ! grep -qxF "$cat" <<<"$valid_categories"; then
      state=$(jq -c --arg c "$cat" 'del(.[$c])' <<<"$state")
    fi
  done < <(jq -r 'keys[]' <<<"$state")

  _list_state_write "$state_file" "$state"
}

# _list_state_fetch <url> <out_tmp> <headers_file> <verify_cert> [extra curl args...]
# Thin wrapper around the curl invocation, factored out so tests can stub
# it (file:// URLs have no HTTP headers/status codes, so they can't
# exercise conditional-request behavior).
#
# Prints the HTTP status code on stdout ("000" if no response at all);
# returns curl's exit status.
# curl hardening: TLS 1.2 minimum, redirects capped and restricted to
# http(s) - and, for a https:// url, further restricted to https:// only
# on redirect - 100 MB download cap. verify_cert (true/false/"system"/a sha256// pin
# - same grammar as a site's, see lib/validate.sh) controls certificate
# verification the same way it does for the UniFi API; a [WARN] is printed
# when it leaves verification off.
#
# Retries are a loop here, not curl's --retry: curl 8.14.1 (shipped with
# macOS) exits 0 with --retry even when the transfer failed, so a 404 or a
# download cut off half way would pass for a complete list. Up to 5
# retries, on the errors --retry considers transient. HTTP 429 is left out:
# retrying within seconds is not what a rate-limiting provider asked for.
_list_state_fetch() {
  local url="$1" out_tmp="$2" headers_file="$3" verify_cert="$4"; shift 4
  local proto_redir http_code rc attempt=0
  case "$url" in
    https://*) proto_redir="=https" ;;
    *)         proto_redir="=https,http" ;;
  esac
  _verify_cert_is_off "$verify_cert" && echo "[WARN] TLS verification is OFF for $url." >&2

  local -a tls_opts=() extra
  while IFS= read -r extra; do
    tls_opts+=("$extra")
  done < <(_verify_cert_curl_opts "$verify_cert")

  # ${tls_opts[@]+...}: bash before 4.4 treats a plain expansion of an
  # empty array as an unbound variable under set -u.
  while :; do
    rc=0
    http_code=$(curl "$url" -o "$out_tmp" -D "$headers_file" -sfL --tlsv1.2 \
      --connect-timeout 30 --max-time 180 --max-redirs 5 \
      --proto-redir "$proto_redir" --max-filesize 104857600 \
      ${tls_opts[@]+"${tls_opts[@]}"} \
      -w '%{http_code}' "$@") || rc=$?
    (( rc == 0 || attempt >= 5 )) && break
    case "$rc:$http_code" in
      5:*|6:*|28:*|22:408|22:500|22:502|22:503|22:504) ;;
      *) break ;;
    esac
    sleep $(( 1 << attempt ))
    attempt=$(( attempt + 1 ))
  done
  printf '%s' "$http_code"
  return "$rc"
}

# Strips a single trailing carriage return: jq.exe on Windows emits CRLF,
# and command substitution only strips the "\n", breaking exact string
# comparisons. Harmless where there is no "\r".
_list_state_strip_cr() {
  local v="$1"
  echo "${v%$'\r'}"
}

# Case-insensitive header lookup: prints the value of <header_name> from
# an HTTP header dump (as written by curl -D), CRLF-stripped, using the
# last occurrence if the header repeats (e.g. across a redirect chain).
_list_state_header_value() {
  local header_name="$1" headers_file="$2"
  grep -i "^${header_name}:" "$headers_file" 2>/dev/null \
    | tail -1 \
    | sed -E "s/^[^:]+:[[:space:]]*//" \
    | tr -d '\r\n'
}
