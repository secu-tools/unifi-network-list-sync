#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Persistent per-category sync state: a single small file
# (config/.lists_state.json) recording, for each lists.json category,
# just enough to tell a later run whether anything actually needs to be
# re-fetched/re-processed/re-pushed - the source's url/preprocess/json_path
# (so an edited config entry is never compared against a hash computed
# under different extraction rules), the HTTP validators from the last
# fetch (Last-Modified/ETag, for a conditional request), a content_hash of
# the last processed (deduped, CIDR-merged) output, and when that was
# recorded.
#
# Deliberately does NOT persist any list content, raw or processed: the
# actual bytes are only ever needed for the duration of one run (see
# lib/list_sync.sh's fetch_category_content), and can live in that run's
# own temp directory. This file is the entire cross-run footprint.
#
# Not shared between concurrent runs - sync_lists.sh's run lock (see
# lib/lock.sh) already ensures only one process touches this at a time, so
# no extra locking is done here.

_LIST_STATE_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_LIST_STATE_LIB_DIR/shell_compat.sh"
# _list_state_fetch below needs _verify_cert_curl_opts/_verify_cert_is_off.
source "$_LIST_STATE_LIB_DIR/unifi_api.sh"

# Prints the state JSON object, or "{}" if there is none yet or it is
# unreadable/corrupt (treated the same as "empty state", never fatal).
_list_state_read() {
  local file="$1" out=""
  if [[ -f "$file" ]]; then
    # The "|| true" matters under zsh: unlike bash, zsh applies "set -e" to
    # commands inside a $(...) substitution, so a failing jq here would abort
    # this function before the fallback below ever runs.
    out=$(jq -c '.' "$file" 2>/dev/null) || true
  fi
  # Some jq builds (seen on UniFi OS) exit 0 with empty stdout instead of
  # failing on malformed JSON, since a bare "." never has to materialize an
  # output for the corrupt value if nothing downstream demands one - so an
  # empty result is treated as corrupt/missing too, not just a non-zero exit.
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
# Writes (or overwrites) one category's recorded state: which source it
# came from (so a later config edit is detected instead of compared
# against a hash computed under different extraction rules), the HTTP
# validators from the fetch that produced content_hash, and when this was
# recorded.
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
# Thin wrapper around the actual curl invocation, factored out on its own
# so tests can stub it (same pattern tests/test_list_sync.sh already uses
# for unifi_create_firewall_group/unifi_replace_firewall_group) instead of
# needing a real HTTP server - file:// URLs, used everywhere else in this
# test suite, have no HTTP headers or status codes to speak of, so they
# cannot exercise conditional-request behavior at all.
#
# Prints the HTTP status code on stdout (curl's own %{http_code}, which is
# "000" if no response was received at all); returns curl's exit status.
# curl hardening: redirects capped and restricted to http(s) - and, for a
# https:// url, further restricted to https:// only on redirect - 100 MB
# download cap, 5 retries. verify_cert (true/false/"system"/a sha256// pin
# - same grammar as a site's, see lib/validate.sh) controls certificate
# verification the same way it does for the UniFi API; a [WARN] is printed
# when it leaves verification off.
_list_state_fetch() {
  local url="$1" out_tmp="$2" headers_file="$3" verify_cert="$4"; shift 4
  local proto_redir
  case "$url" in
    https://*) proto_redir="=https" ;;
    *)         proto_redir="=https,http" ;;
  esac
  _verify_cert_is_off "$verify_cert" && echo "[WARN] TLS verification is OFF for $url." >&2

  local -a tls_opts=() extra
  while IFS= read -r extra; do
    tls_opts+=("$extra")
  done < <(_verify_cert_curl_opts "$verify_cert")

  curl "$url" -o "$out_tmp" -D "$headers_file" -sfL \
    --connect-timeout 30 --max-time 180 --max-redirs 5 \
    --proto-redir "$proto_redir" --max-filesize 104857600 --retry 5 \
    "${tls_opts[@]}" \
    -w '%{http_code}' "$@"
}

# Strips a single trailing carriage return, if present. jq's output is
# fed through `read`/command substitution in a few places below, and on
# some platforms (e.g. jq.exe on Windows) that output is CRLF-terminated;
# command substitution only strips the trailing "\n", leaving a stray
# "\r" that would otherwise break exact filename/string comparisons.
# Harmless everywhere else, where there is no "\r" to strip.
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
