#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/list_state.sh - the small persistent per-category
# state file (config/.lists_state.json). Only the low-level read/write/
# prune/fetch-wrapper/header-parsing primitives; the skip-if-unchanged
# orchestration on top is tested in tests/test_list_sync.sh.

source "$ROOT_DIR/lib/list_state.sh"

setup() {
  STATE_DIR="$(mktemp -d)"
  STATE_FILE="$STATE_DIR/.lists_state.json"
}

teardown() {
  rm -rf "$STATE_DIR"
}

# On a filesystem that doesn't honor chmod (our stand-in for NTFS), mode
# assertions below would be meaningless - skip them there, same pattern
# tests/test_permissions.sh uses.
_skip_if_no_posix_perms() {
  local probe
  probe=$(mktemp)
  chmod 700 "$probe" 2>/dev/null
  local mode
  mode=$(stat -c '%a' "$probe" 2>/dev/null || stat -f '%Lp' "$probe" 2>/dev/null)
  rm -f "$probe"
  [[ "$mode" == "700" ]]
}

# --- read/write round trip ---

test_state_read_returns_empty_object_when_no_file_exists() {
  local out
  out=$(_list_state_read "$STATE_FILE")
  assert_eq "{}" "$out"
}

test_state_write_then_read_round_trips() {
  _list_state_write "$STATE_FILE" '{"firehol_level1":{"url":"https://example.com/a","preprocess":"cat","json_path":"","last_modified":"Mon, 01 Jan 2026 00:00:00 GMT","etag":null,"content_hash":"123 456","updated_at":"2026-01-01T00:00:00Z"}}'
  local out
  out=$(_list_state_read "$STATE_FILE")
  assert_eq "https://example.com/a" "$(jq -r '.firehol_level1.url' <<<"$out")"
  assert_eq "Mon, 01 Jan 2026 00:00:00 GMT" "$(jq -r '.firehol_level1.last_modified' <<<"$out")"
}

test_state_write_sets_restrictive_permissions() {
  _skip_if_no_posix_perms || return 0
  _list_state_write "$STATE_FILE" '{}'
  local mode
  mode=$(stat -c '%a' "$STATE_FILE" 2>/dev/null || stat -f '%Lp' "$STATE_FILE" 2>/dev/null)
  assert_eq "600" "$mode"
}

test_state_read_recovers_from_corrupt_json() {
  echo 'not valid json{{{' > "$STATE_FILE"
  local out
  out=$(_list_state_read "$STATE_FILE")
  assert_eq "{}" "$out"
}

# --- list_state_set_entry ---

test_set_entry_writes_all_fields() {
  list_state_set_entry "$STATE_FILE" "firehol_level1" "https://example.com/a" "cat" "" \
    "Tue, 07 Jul 2026 00:00:00 GMT" '"etag1"' "111 222"
  local out
  out=$(_list_state_read "$STATE_FILE")
  assert_eq "https://example.com/a" "$(jq -r '.firehol_level1.url' <<<"$out")"
  assert_eq "cat" "$(jq -r '.firehol_level1.preprocess' <<<"$out")"
  assert_eq "" "$(jq -r '.firehol_level1.json_path' <<<"$out")"
  assert_eq "Tue, 07 Jul 2026 00:00:00 GMT" "$(jq -r '.firehol_level1.last_modified' <<<"$out")"
  assert_eq '"etag1"' "$(jq -r '.firehol_level1.etag' <<<"$out")"
  assert_eq "111 222" "$(jq -r '.firehol_level1.content_hash' <<<"$out")"
  assert_eq "1" "$([[ -n "$(jq -r '.firehol_level1.updated_at' <<<"$out")" ]] && echo 1 || echo 0)"
}

test_set_entry_stores_null_for_empty_last_modified_and_etag() {
  list_state_set_entry "$STATE_FILE" "cat_a" "https://example.com/a" "cat" "" "" "" "111 222"
  local out
  out=$(_list_state_read "$STATE_FILE")
  assert_eq "null" "$(jq -r '.cat_a.last_modified // "null"' <<<"$out")"
  assert_eq "null" "$(jq -r '.cat_a.etag // "null"' <<<"$out")"
}

test_set_entry_overwrites_an_existing_entry() {
  list_state_set_entry "$STATE_FILE" "cat_a" "https://example.com/a" "cat" "" "lm1" "e1" "hash1"
  list_state_set_entry "$STATE_FILE" "cat_a" "https://example.com/a" "cat" "" "lm2" "e2" "hash2"
  local out
  out=$(_list_state_read "$STATE_FILE")
  assert_eq "hash2" "$(jq -r '.cat_a.content_hash' <<<"$out")"
  assert_eq "1" "$(jq '. | length' <<<"$out")"
}

# --- header parsing ---

test_header_value_is_case_insensitive_and_strips_crlf() {
  local hf
  hf=$(mktemp)
  printf 'HTTP/1.1 200 OK\r\nLast-Modified: Tue, 07 Jul 2026 14:28:48 GMT\r\nETag: "abc123"\r\n\r\n' > "$hf"
  assert_eq "Tue, 07 Jul 2026 14:28:48 GMT" "$(_list_state_header_value "last-modified" "$hf")"
  assert_eq '"abc123"' "$(_list_state_header_value "etag" "$hf")"
  rm -f "$hf"
}

test_header_value_uses_the_last_occurrence_across_a_redirect_chain() {
  local hf
  hf=$(mktemp)
  printf 'HTTP/1.1 301 Moved\r\nLast-Modified: Mon, 01 Jan 2026 00:00:00 GMT\r\n\r\nHTTP/1.1 200 OK\r\nLast-Modified: Tue, 07 Jul 2026 14:28:48 GMT\r\n\r\n' > "$hf"
  assert_eq "Tue, 07 Jul 2026 14:28:48 GMT" "$(_list_state_header_value "last-modified" "$hf")"
  rm -f "$hf"
}

test_header_value_is_empty_when_header_absent() {
  local hf
  hf=$(mktemp)
  printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n' > "$hf"
  assert_empty "$(_list_state_header_value "last-modified" "$hf")"
  rm -f "$hf"
}

# --- list_state_prune_orphans ---

test_prune_orphans_removes_entries_no_longer_referenced() {
  _list_state_write "$STATE_FILE" '{
    "keep_me": {"url": "https://example.com/keep", "preprocess": "cat", "json_path": "", "last_modified": null, "etag": null, "content_hash": "1 1", "updated_at": "2026-01-01T00:00:00Z"},
    "drop_me": {"url": "https://example.com/drop", "preprocess": "cat", "json_path": "", "last_modified": null, "etag": null, "content_hash": "2 2", "updated_at": "2026-01-01T00:00:00Z"}
  }'

  list_state_prune_orphans "$STATE_FILE" "keep_me"

  local out
  out=$(_list_state_read "$STATE_FILE")
  assert_eq "https://example.com/keep" "$(jq -r '.keep_me.url' <<<"$out")"
  assert_eq "null" "$(jq -r '.drop_me // "null"' <<<"$out")"
}

test_prune_orphans_is_a_noop_when_no_state_file_exists_yet() {
  local rc=0
  list_state_prune_orphans "$STATE_FILE" "whatever" || rc=$?
  assert_status 0 "$rc"
}

test_prune_orphans_keeps_everything_when_all_categories_are_still_valid() {
  _list_state_write "$STATE_FILE" '{"cat_a": {"url": "https://example.com/a", "preprocess": "cat", "json_path": "", "last_modified": null, "etag": null, "content_hash": "1 1", "updated_at": "2026-01-01T00:00:00Z"}}'

  list_state_prune_orphans "$STATE_FILE" "cat_a"

  local out
  out=$(_list_state_read "$STATE_FILE")
  assert_eq "https://example.com/a" "$(jq -r '.cat_a.url' <<<"$out")"
}

# --- _list_state_fetch wrapper ---
# (Just proves the wrapper shells out to curl with the documented flags
# and prints the http_code - the substantive conditional-request behavior
# built on top of it is exercised in tests/test_list_sync.sh, via a
# stubbed _list_state_fetch, the same pattern used for
# unifi_create_firewall_group/unifi_replace_firewall_group.)

test_list_state_fetch_downloads_and_reports_status_code_for_a_file_url() {
  local src out headers
  src=$(mktemp)
  echo "hello" > "$src"
  local src_root
  src_root="$(dirname "$src")"
  command -v cygpath >/dev/null 2>&1 && src_root="$(cygpath -m "$src_root")"

  out=$(mktemp)
  headers=$(mktemp)
  _list_state_fetch "file://$src_root/$(basename "$src")" "$out" "$headers" "true" >/dev/null
  assert_eq "hello" "$(cat "$out")"
  rm -f "$src" "$out" "$headers"
}

test_list_state_fetch_warns_when_verify_cert_is_false() {
  # Under $STATE_DIR (mktemp -d in setup(), rm -rf'd in teardown()) rather
  # than bare mktemp calls, so these don't leak loose files into the
  # system temp directory on every run.
  curl() { return 1; }
  local warnings
  warnings=$(_list_state_fetch "https://example.com/list.txt" "$STATE_DIR/out" "$STATE_DIR/headers" "false" 2>&1 >/dev/null) || true
  unset -f curl
  assert_contains "$warnings" "TLS verification is OFF"
}

test_list_state_fetch_does_not_warn_when_verify_cert_is_true() {
  curl() { return 1; }
  local warnings
  warnings=$(_list_state_fetch "https://example.com/list.txt" "$STATE_DIR/out" "$STATE_DIR/headers" "true" 2>&1 >/dev/null) || true
  unset -f curl
  assert_not_contains "$warnings" "TLS verification is OFF"
}

test_list_state_fetch_passes_k_to_curl_when_verify_cert_is_false() {
  local recorded="$STATE_DIR/curl_args.txt"
  curl() { { printf '%s\n' "$@"; echo "__END__"; } > "$recorded"; return 1; }
  _list_state_fetch "https://example.com/list.txt" "$STATE_DIR/out" "$STATE_DIR/headers" "false" >/dev/null 2>&1 || true
  unset -f curl
  assert_contains "$(cat "$recorded")" $'\n-k\n'
}

test_list_state_fetch_enforces_a_tls_1_2_minimum() {
  local recorded="$STATE_DIR/curl_args.txt"
  curl() { { printf '%s\n' "$@"; echo "__END__"; } > "$recorded"; return 1; }
  _list_state_fetch "https://example.com/list.txt" "$STATE_DIR/out" "$STATE_DIR/headers" "true" >/dev/null 2>&1 || true
  unset -f curl
  assert_contains "$(cat "$recorded")" $'\n--tlsv1.2\n'
}

# _fetch_with_failing_curl <curl_rc> <http_code>: runs _list_state_fetch
# against a curl that always fails that way, without really sleeping.
# Prints "<return status> <number of curl calls>".
_fetch_with_failing_curl() {
  local curl_rc="$1" code="$2" calls="$STATE_DIR/calls" rc=0
  : > "$calls"
  curl() { echo x >> "$calls"; printf '%s' "$code"; return "$curl_rc"; }
  sleep() { :; }
  _list_state_fetch "https://example.com/list.txt" "$STATE_DIR/out" "$STATE_DIR/headers" "true" >/dev/null || rc=$?
  unset -f curl sleep
  echo "$rc $(wc -l < "$calls" | tr -d '[:space:]')"
}

test_list_state_fetch_reports_a_truncated_download_as_failed() {
  assert_eq "18 1" "$(_fetch_with_failing_curl 18 200)"
}

test_list_state_fetch_does_not_retry_a_permanent_http_error() {
  assert_eq "22 1" "$(_fetch_with_failing_curl 22 404)"
  assert_eq "22 1" "$(_fetch_with_failing_curl 22 429)"
}

test_list_state_fetch_retries_transient_errors_then_gives_up() {
  assert_eq "22 6" "$(_fetch_with_failing_curl 22 503)"
  assert_eq "28 6" "$(_fetch_with_failing_curl 28 000)"
}

test_list_state_fetch_does_not_use_curls_own_retry() {
  # curl 8.14.1 exits 0 on failure when --retry is given.
  local recorded="$STATE_DIR/curl_args.txt"
  curl() { printf '%s\n' "$@" > "$recorded"; return 1; }
  _list_state_fetch "https://example.com/list.txt" "$STATE_DIR/out" "$STATE_DIR/headers" "true" >/dev/null 2>&1 || true
  unset -f curl
  assert_not_contains "$(cat "$recorded")" "--retry"
}
