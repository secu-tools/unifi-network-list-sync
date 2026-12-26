#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Tests for lib/list_sync.sh. No real network or UniFi controller is
# involved: fetch_list/fetch_category_content are exercised against a
# local fixture via a file:// URL (or, for conditional-request behavior,
# via a stubbed _list_state_fetch - file:// URLs have no HTTP headers or
# status codes to speak of, so they cannot exercise
# If-Modified-Since/If-None-Match/304 behavior at all), and the UniFi API
# calls sync_list_category depends on (unifi_create_firewall_group /
# unifi_replace_firewall_group, normally from lib/unifi_api.sh) are
# replaced with fakes that record what they were called with.

source "$ROOT_DIR/lib/config.sh"
source "$ROOT_DIR/lib/list_sync.sh"

setup() {
  # curl needs a real filesystem path after file://. On plain POSIX systems
  # ROOT_DIR already is one; under Windows/MSYS, curl is a native build
  # that requires the Windows-style form (cygpath -m), not the MSYS one.
  FIXTURE_ROOT="$ROOT_DIR"
  if command -v cygpath >/dev/null 2>&1; then
    FIXTURE_ROOT="$(cygpath -m "$ROOT_DIR")"
  fi

  TMP_DIR="$(mktemp -d)"
  SITE_FILE="$TMP_DIR/site.json"
  CALLS_LOG="$TMP_DIR/calls.log"
  STATE_FILE="$TMP_DIR/.lists_state.json"
  RAW_DIR="$TMP_DIR/raw"
  mkdir -p "$RAW_DIR"
  : > "$CALLS_LOG"

  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "groups": {}}
EOF

  unifi_create_firewall_group() {
    local name="$2"
    echo "gid-$(printf '%s' "$name" | tr -c 'a-zA-Z0-9' '-')"
  }
  unifi_replace_firewall_group() {
    local group_id="$2" name="$3" group_type="$4" members_file="$5"
    local count=0
    [[ -f "$members_file" ]] && count=$(wc -l < "$members_file" | tr -d '[:space:]')
    echo "$group_id|$name|$group_type|$count" >> "$CALLS_LOG"
  }

  # fetch_category_content's in-run URL memo is global state (see lib/list_sync.sh) - it must not leak between tests (or
  # between two calls simulating separate runs within the same test).
  _category_reset_url_memos
}

teardown() {
  rm -rf "$TMP_DIR"
}

_site_json() {
  jq -c --arg f "$SITE_FILE" '. + {_file: $f}' "$SITE_FILE"
}

_url_root() {
  local dir="$1"
  command -v cygpath >/dev/null 2>&1 && dir="$(cygpath -m "$dir")"
  echo "$dir"
}

test_group_name_from_template_substitutes_percent_d() {
  local output
  output=$(_group_name_from_template "Firehol Level 2-%d" 3)
  assert_eq "Firehol Level 2-3" "$output"
}

test_group_name_from_template_uses_template_as_is_for_first_group() {
  local output
  output=$(_group_name_from_template "Cloudflare IPv4" 1)
  assert_eq "Cloudflare IPv4" "$output"
}

test_group_name_from_template_appends_number_for_later_groups() {
  local output
  output=$(_group_name_from_template "Cloudflare IPv4" 2)
  assert_eq "Cloudflare IPv4 2" "$output"
}

test_group_name_from_template_handles_a_template_starting_with_a_dash() {
  # "-" is in name_template's allowed character set (see validate.sh), so a
  # template beginning with one must not be mistaken for a printf option.
  local output
  output=$(_group_name_from_template "-Blocked %d" 2)
  assert_eq "-Blocked 2" "$output"
}

test_fetch_list_downloads_normalizes_and_warns_on_unparsable_lines() {
  local out warnings
  out="$TMP_DIR/out.txt"
  warnings=$(fetch_list "file://$FIXTURE_ROOT/tests/fixtures/sample_list.txt" "$out" 2>&1 >/dev/null)
  assert_contains "$warnings" "skipped 1 unparsable"

  local -a lines
  mapfile -t lines < "$out"
  assert_eq "3" "${#lines[@]}"
  assert_eq "198.51.100.1" "${lines[0]}"
  assert_eq "203.0.113.0/24" "${lines[1]}"
  assert_eq "2001:0db8:0000:0000:0000:0000:dead:beef" "${lines[2]}"
}

test_fetch_list_refuses_a_dangerous_preprocess_pipeline() {
  # The preprocess string comes from config/lists.json; anything outside
  # the plain-filter allowlist must never reach eval, and nothing may be
  # executed or downloaded when it is rejected.
  local out output rc=0
  out="$TMP_DIR/out.txt"
  output=$(fetch_list "file://$FIXTURE_ROOT/tests/fixtures/sample_list.txt" "$out" \
    "cut -f1; touch $TMP_DIR/pwned" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "Refusing to sync"
  assert_file_not_exists "$TMP_DIR/pwned"
  assert_file_not_exists "$out"
}

test_fetch_list_refuses_a_non_allowlisted_preprocess_command() {
  local out output rc=0
  out="$TMP_DIR/out.txt"
  output=$(fetch_list "file://$FIXTURE_ROOT/tests/fixtures/sample_list.txt" "$out" \
    "awk NF" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "not in the allowed set"
}

test_fetch_list_preprocess_joins_tab_delimited_columns_into_cidrs() {
  # DShield's block.txt splits network and prefix across tab-separated
  # columns; "cut -f1,3 | tr '<TAB>' '/'" stitches them into "ip/prefix"
  # using only allowlisted filters (config authors write the tab as a
  # JSON "\t" escape, decoded by jq before it reaches the pipeline).
  local out pp
  out="$TMP_DIR/out.txt"
  pp="cut -f1,3 | tr '$(printf '\t')' '/'"
  fetch_list "file://$FIXTURE_ROOT/tests/fixtures/dshield_block.txt" "$out" "$pp" >/dev/null 2>&1

  local -a lines
  mapfile -t lines < "$out"
  assert_eq "2" "${#lines[@]}"
  assert_eq "198.51.100.0/24" "${lines[0]}"
  assert_eq "203.0.113.0/24" "${lines[1]}"
}

test_sync_list_category_skips_and_fails_when_processed_file_is_empty() {
  # An empty (or fully-unparsable) processed file is treated as a broken
  # feed: the category's existing groups must be left exactly as they
  # are, and the run must report failure - never push empty member lists.
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "groups": {"testcat": [
  {"group_id": "gid-a", "group_name": "Test Cat-1", "group_type": "address-group"}
]}}
EOF
  local empty_file
  empty_file="$TMP_DIR/empty.list"
  : > "$empty_file"

  local site output rc=0
  site=$(_site_json)
  output=$(sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$empty_file" 2>&1) || rc=$?

  assert_status 1 "$rc"
  assert_contains "$output" "no valid entries"
  assert_eq "0" "$(wc -l < "$CALLS_LOG" | tr -d '[:space:]')" "no group updates should have been pushed"
  assert_eq "1" "$(jq '.groups.testcat | length' "$SITE_FILE")" "registered groups unchanged"
}

test_sync_list_category_fails_when_processed_file_is_missing() {
  local site output rc=0
  site=$(_site_json)
  output=$(sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$TMP_DIR/does-not-exist.list" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "No processed content available"
}

test_json_path_jq_filter_rejects_malformed_paths() {
  local jpath rc
  for jpath in "prefixes[].ip" "a..b" "a b" ".x" "x." 'a"b' "a|b" ""; do
    rc=0
    _json_path_jq_filter "$jpath" >/dev/null || rc=$?
    assert_status 1 "$rc" "jpath=$jpath"
  done
}

test_fetch_list_json_path_extracts_aws_ipv4_prefixes() {
  # AWS publishes its ranges as JSON (ip-ranges.json), not one CIDR per
  # line - json_path "prefixes.ip_prefix" pulls out only that field,
  # ignoring ipv6_prefixes and the region/service metadata.
  local out
  out="$TMP_DIR/out.txt"
  fetch_list "file://$FIXTURE_ROOT/tests/fixtures/aws_ip_ranges.json" "$out" "" "prefixes.ip_prefix" >/dev/null 2>&1

  local -a lines
  mapfile -t lines < "$out"
  assert_eq "2" "${#lines[@]}"
  assert_eq "198.51.100.0/24" "${lines[0]}"
  assert_eq "203.0.113.5" "${lines[1]}"
}

test_fetch_list_json_path_extracts_aws_ipv6_prefixes() {
  local out
  out="$TMP_DIR/out.txt"
  fetch_list "file://$FIXTURE_ROOT/tests/fixtures/aws_ip_ranges.json" "$out" "" "ipv6_prefixes.ipv6_prefix" >/dev/null 2>&1

  local -a lines
  mapfile -t lines < "$out"
  assert_eq "1" "${#lines[@]}"
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/32" "${lines[0]}"
}

test_fetch_list_json_path_skips_entries_missing_the_field() {
  # Google's cloud.json mixes ipv4Prefix and ipv6Prefix entries in the
  # same "prefixes" array - a path naming one field must silently skip
  # entries that only have the other.
  local out
  out="$TMP_DIR/out.txt"
  fetch_list "file://$FIXTURE_ROOT/tests/fixtures/gcp_cloud.json" "$out" "" "prefixes.ipv4Prefix" >/dev/null 2>&1

  local -a lines
  mapfile -t lines < "$out"
  assert_eq "2" "${#lines[@]}"
  assert_eq "198.51.100.0/24" "${lines[0]}"
  assert_eq "203.0.113.5" "${lines[1]}"

  fetch_list "file://$FIXTURE_ROOT/tests/fixtures/gcp_cloud.json" "$out" "" "prefixes.ipv6Prefix" >/dev/null 2>&1
  mapfile -t lines < "$out"
  assert_eq "1" "${#lines[@]}"
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/32" "${lines[0]}"
}

test_fetch_list_json_path_handles_deep_nesting_and_string_array_leaves() {
  # A path must descend through multiple object levels, and a leaf that is
  # an array of strings (rather than an array of objects) must work too.
  cat > "$TMP_DIR/nested.json" <<'EOF'
{"data": {"ranges": {"ipv4": ["198.51.100.0/24", "203.0.113.5"], "ipv6": ["2001:db8::/32"]}}}
EOF
  local url_root
  url_root="$(_url_root "$TMP_DIR")"

  local out
  out="$TMP_DIR/out.txt"
  fetch_list "file://$url_root/nested.json" "$out" "" "data.ranges.ipv4" >/dev/null 2>&1

  local -a lines
  mapfile -t lines < "$out"
  assert_eq "2" "${#lines[@]}"
  assert_eq "198.51.100.0/24" "${lines[0]}"
  assert_eq "203.0.113.5" "${lines[1]}"
}

test_fetch_list_json_path_handles_a_top_level_array() {
  # Some feeds serve a bare JSON array of objects at the top level.
  cat > "$TMP_DIR/toparray.json" <<'EOF'
[{"ip": "198.51.100.0/24"}, {"ip": "203.0.113.5"}, {"other": "ignored"}]
EOF
  local url_root
  url_root="$(_url_root "$TMP_DIR")"

  local out
  out="$TMP_DIR/out.txt"
  fetch_list "file://$url_root/toparray.json" "$out" "" "ip" >/dev/null 2>&1

  local -a lines
  mapfile -t lines < "$out"
  assert_eq "2" "${#lines[@]}"
}

test_fetch_list_json_path_matching_nothing_yields_an_empty_file() {
  # A wrong (but well-formed) path extracts nothing; sync_list_category
  # then treats the empty result as a broken feed and leaves the existing
  # groups untouched (covered by its own test above).
  local out
  out="$TMP_DIR/out.txt"
  fetch_list "file://$FIXTURE_ROOT/tests/fixtures/aws_ip_ranges.json" "$out" "" "no.such.path" >/dev/null 2>&1
  assert_eq "0" "$(wc -l < "$out" | tr -d '[:space:]')"
}

test_fetch_list_refuses_a_malformed_json_path() {
  local out output rc=0
  out="$TMP_DIR/out.txt"
  output=$(fetch_list "file://$FIXTURE_ROOT/tests/fixtures/aws_ip_ranges.json" "$out" "" 'prefixes[].ip_prefix' 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "json_path"
  assert_file_not_exists "$out"
}

test_fetch_list_json_path_takes_priority_over_preprocess() {
  # json_path and preprocess are mutually exclusive at config-validation
  # time (see test_validate.sh), but fetch_list itself must still behave
  # sensibly if ever called with both: json_path wins and preprocess is
  # never evaluated.
  local out
  out="$TMP_DIR/out.txt"
  fetch_list "file://$FIXTURE_ROOT/tests/fixtures/aws_ip_ranges.json" "$out" "cut -f1" "prefixes.ip_prefix" >/dev/null 2>&1

  local -a lines
  mapfile -t lines < "$out"
  assert_eq "2" "${#lines[@]}"
}

test_fetch_list_merges_adjacent_entries_into_cidr_blocks() {
  # The fetch pipeline compresses lists losslessly: adjacent/overlapping
  # entries collapse into the minimal CIDR blocks covering the exact same
  # addresses (see lib/cidr_merge.sh and tests/test_cidr_merge.sh).
  printf '10.0.0.0/25\n10.0.0.128/25\n2001:db8::/65\n2001:db8:0:0:8000::/65\n' > "$TMP_DIR/mergeable.txt"
  local url_root
  url_root="$(_url_root "$TMP_DIR")"

  local out
  out="$TMP_DIR/out.txt"
  fetch_list "file://$url_root/mergeable.txt" "$out" >/dev/null 2>&1

  local -a lines
  mapfile -t lines < "$out"
  assert_eq "2" "${#lines[@]}"
  assert_eq "10.0.0.0/24" "${lines[0]}"
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/64" "${lines[1]}"
}

test_fetch_list_reports_warning_not_failure_when_url_unreachable() {
  local out missing rc=0 output
  out="$TMP_DIR/out.txt"
  missing="$(_url_root "$TMP_DIR")"
  output=$(fetch_list "file://$missing/does-not-exist.txt" "$out" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "Unable to get list from"
}

# _curl_proto_redir_for <url>: stubs curl to record whatever value follows
# --proto-redir in its argv, runs fetch_list against url (curl itself
# fails - the stub never touches the network - so fetch_list's own return
# status/warning are irrelevant here, only what it invoked curl with),
# then prints the recorded value.
_curl_proto_redir_for() {
  local url="$1" out="$TMP_DIR/out.txt" recorded="$TMP_DIR/proto_redir.txt"
  : > "$recorded"
  curl() {
    local -a args=("$@")
    local i
    for (( i = 0; i < ${#args[@]}; i++ )); do
      if [[ "${args[$i]}" == "--proto-redir" ]]; then
        printf '%s' "${args[$((i + 1))]}" > "$recorded"
      fi
    done
    return 1
  }
  fetch_list "$url" "$out" >/dev/null 2>&1 || true
  unset -f curl
  cat "$recorded"
}

test_fetch_list_locks_an_https_feed_to_https_only_redirects() {
  local value
  value=$(_curl_proto_redir_for "https://example.invalid/list.txt")
  assert_eq "=https" "$value" "an https:// feed must not be redirectable down to plaintext http"
}

test_fetch_list_allows_either_scheme_on_redirect_for_an_http_feed() {
  local value
  value=$(_curl_proto_redir_for "http://example.invalid/list.txt")
  assert_eq "=https,http" "$value" "an http:// feed has nothing to downgrade from, so redirects keep allowing either scheme"
}

# _fetch_list_curl_args_for <url> [verify_cert]: like
# _curl_proto_redir_for, but records the whole curl argv (newline-joined,
# with a trailing "__END__" sentinel so a match on the very last arg
# still has a newline after it once command substitution strips the
# string's own trailing newline) instead of just --proto-redir's value.
_fetch_list_curl_args_for() {
  local url="$1" verify_cert="${2:-}" out="$TMP_DIR/out.txt" recorded="$TMP_DIR/curl_args.txt"
  : > "$recorded"
  curl() { { printf '%s\n' "$@"; echo "__END__"; } > "$recorded"; return 1; }
  if [[ -n "$verify_cert" ]]; then
    fetch_list "$url" "$out" cat "" "$verify_cert" >/dev/null 2>&1 || true
  else
    fetch_list "$url" "$out" >/dev/null 2>&1 || true
  fi
  unset -f curl
  cat "$recorded"
}

test_fetch_list_defaults_to_normal_verification() {
  local args
  args=$(_fetch_list_curl_args_for "https://example.com/list.txt")
  assert_not_contains "$args" $'\n-k\n'
}

test_fetch_list_passes_k_when_verify_cert_is_false() {
  local args
  args=$(_fetch_list_curl_args_for "https://example.com/list.txt" "false")
  assert_contains "$args" $'\n-k\n'
}

test_fetch_list_passes_pinnedpubkey_for_a_sha256_pin() {
  local args
  args=$(_fetch_list_curl_args_for "https://example.com/list.txt" "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
  assert_contains "$args" $'\n--pinnedpubkey\nsha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n'
}

test_fetch_list_enforces_a_tls_1_2_minimum() {
  local args
  args=$(_fetch_list_curl_args_for "https://example.com/list.txt")
  assert_contains "$args" $'\n--tlsv1.2\n'
}

test_fetch_list_warns_when_verify_cert_is_false() {
  local out="$TMP_DIR/out.txt" warnings
  curl() { return 1; }
  warnings=$(fetch_list "https://example.com/list.txt" "$out" cat "" "false" 2>&1 >/dev/null) || true
  unset -f curl
  assert_contains "$warnings" "TLS verification is OFF"
}

test_fetch_list_does_not_warn_by_default() {
  local out="$TMP_DIR/out.txt" warnings
  curl() { return 1; }
  warnings=$(fetch_list "https://example.com/list.txt" "$out" 2>&1 >/dev/null) || true
  unset -f curl
  assert_not_contains "$warnings" "TLS verification is OFF"
}

# --- fetch_category_content: once-per-run fetch, skip-if-unchanged, --force ---
#
# _list_state_fetch is stubbed for every test that exercises conditional-
# request/304 behavior, the same way unifi_create_firewall_group/
# unifi_replace_firewall_group are stubbed above: file:// URLs have no
# HTTP headers or status codes at all, so they cannot exercise
# If-Modified-Since/If-None-Match/304 behavior - only a real HTTP server
# could, and this suite deliberately never touches the network.

_stub_fetch_200() {
  # bash functions do not close over a caller's locals - "body"/"lm"/"etag"
  # would be gone by the time _list_state_fetch is actually invoked (it's
  # called later, from a different call stack), so these are plain
  # globals instead.
  _STUB_BODY="${1:-content}"
  _STUB_LM="${2:-Tue, 07 Jul 2026 14:28:48 GMT}"
  _STUB_ETAG="${3:-\"v1\"}"
  _list_state_fetch() {
    local url="$1" out_tmp="$2" headers_file="$3"
    echo "$_STUB_BODY" > "$out_tmp"
    printf 'HTTP/1.1 200 OK\r\nLast-Modified: %s\r\nETag: %s\r\n\r\n' "$_STUB_LM" "$_STUB_ETAG" > "$headers_file"
    echo "200"
    return 0
  }
}

_stub_fetch_304() {
  _list_state_fetch() {
    shift 3
    echo "$*" >> "$ARGS_FILE"
    echo "304"
    return 0
  }
}

test_fetch_category_content_first_run_fetches_unconditionally_and_records_state() {
  ARGS_FILE="$TMP_DIR/args.log"; : > "$ARGS_FILE"
  _stub_fetch_200 "198.51.100.1"
  local out="$TMP_DIR/out.list" rc=0
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out" "$RAW_DIR" || rc=$?
  assert_status 0 "$rc"
  assert_eq "198.51.100.1" "$(cat "$out")"

  local state
  state=$(_list_state_read "$STATE_FILE")
  assert_eq "https://example.com/a.txt" "$(jq -r '.firehol_level1.url' <<<"$state")"
  assert_eq "Tue, 07 Jul 2026 14:28:48 GMT" "$(jq -r '.firehol_level1.last_modified' <<<"$state")"
  assert_eq '"v1"' "$(jq -r '.firehol_level1.etag' <<<"$state")"
}

test_fetch_category_content_passes_verify_cert_through_to_the_fetch() {
  local captured="$TMP_DIR/verify_cert_arg.log"
  _list_state_fetch() {
    local verify_cert="$4"
    echo "$verify_cert" > "$captured"
    echo "hello" > "$2"
    echo "200"
    return 0
  }
  local out="$TMP_DIR/out.list"
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out" "$RAW_DIR" "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" >/dev/null 2>&1
  unset -f _list_state_fetch
  assert_eq "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" "$(cat "$captured")"
}

test_fetch_category_content_defaults_verify_cert_to_true() {
  local captured="$TMP_DIR/verify_cert_arg.log"
  _list_state_fetch() {
    local verify_cert="$4"
    echo "$verify_cert" > "$captured"
    echo "hello" > "$2"
    echo "200"
    return 0
  }
  local out="$TMP_DIR/out.list"
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out" "$RAW_DIR" >/dev/null 2>&1
  unset -f _list_state_fetch
  assert_eq "true" "$(cat "$captured")"
}

test_fetch_category_content_second_run_skips_entirely_when_not_modified() {
  _stub_fetch_200 "198.51.100.1"
  local out1="$TMP_DIR/out1.list"
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out1" "$RAW_DIR" >/dev/null

  # Simulate a brand new run: fresh in-run memo, source now reports 304.
  _category_reset_url_memos
  ARGS_FILE="$TMP_DIR/args.log"; : > "$ARGS_FILE"
  _stub_fetch_304
  local out2="$TMP_DIR/out2.list" rc=0
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out2" "$RAW_DIR" || rc=$?

  assert_status 2 "$rc"
  assert_file_not_exists "$out2"
  local received
  received=$(cat "$ARGS_FILE")
  assert_contains "$received" "If-Modified-Since:"
  assert_contains "$received" "Tue, 07 Jul 2026 14:28:48 GMT"
}

test_fetch_category_content_refreshes_validators_but_skips_push_when_hash_matches() {
  # Upstream returns 200 (e.g. Last-Modified bumped) but the processed
  # content is byte-identical - must still report "unchanged" (skip the
  # push), while recording the fresh validators for next time.
  _stub_fetch_200 "198.51.100.1" "Mon, 01 Jan 2026 00:00:00 GMT" '"old"'
  local out1="$TMP_DIR/out1.list"
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out1" "$RAW_DIR" >/dev/null

  _category_reset_url_memos
  _stub_fetch_200 "198.51.100.1" "Wed, 08 Jul 2026 00:00:00 GMT" '"new"'
  local out2="$TMP_DIR/out2.list" rc=0
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out2" "$RAW_DIR" || rc=$?

  assert_status 2 "$rc"
  local state
  state=$(_list_state_read "$STATE_FILE")
  assert_eq "Wed, 08 Jul 2026 00:00:00 GMT" "$(jq -r '.firehol_level1.last_modified' <<<"$state")"
  assert_eq '"new"' "$(jq -r '.firehol_level1.etag' <<<"$state")"
}

test_fetch_category_content_reports_changed_when_content_actually_differs() {
  _stub_fetch_200 "198.51.100.1"
  local out1="$TMP_DIR/out1.list"
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out1" "$RAW_DIR" >/dev/null

  _category_reset_url_memos
  _stub_fetch_200 "203.0.113.9"
  local out2="$TMP_DIR/out2.list" rc=0
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out2" "$RAW_DIR" || rc=$?

  assert_status 0 "$rc"
  assert_eq "203.0.113.9" "$(cat "$out2")"
  local state
  state=$(_list_state_read "$STATE_FILE")
  assert_contains "$(jq -r '.firehol_level1.content_hash' <<<"$state")" "$(cksum < "$out2")"
}

test_fetch_category_content_force_always_fetches_and_reports_changed() {
  _stub_fetch_200 "198.51.100.1"
  local out1="$TMP_DIR/out1.list"
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out1" "$RAW_DIR" >/dev/null

  # Same content again, but force=1: must still report "changed" and must
  # not send a conditional request (asserted by the stub - it would fail
  # this call outright if it received a conditional header, since a real
  # source might not honor them the same way twice).
  _category_reset_url_memos
  ARGS_FILE="$TMP_DIR/args.log"; : > "$ARGS_FILE"
  _list_state_fetch() {
    local url="$1" out_tmp="$2" headers_file="$3"; shift 3
    echo "$*" >> "$ARGS_FILE"
    echo "198.51.100.1" > "$out_tmp"
    printf 'HTTP/1.1 200 OK\r\nLast-Modified: Tue, 07 Jul 2026 14:28:48 GMT\r\n\r\n' > "$headers_file"
    echo "200"
  }
  local out2="$TMP_DIR/out2.list" rc=0
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 1 "$out2" "$RAW_DIR" || rc=$?

  assert_status 0 "$rc"
  assert_eq "198.51.100.1" "$(cat "$out2")"
  assert_not_contains "$(cat "$ARGS_FILE")" "If-"
}

test_fetch_category_content_shares_one_fetch_across_two_categories_same_url_changed() {
  # Mirrors aws_ipv4/aws_ipv6 sharing ip-ranges.json with different
  # json_path values: only one network call for the pair, each producing
  # its own correctly-extracted output.
  cat > "$TMP_DIR/ranges.json" <<'EOF'
{"prefixes": [{"ip_prefix": "198.51.100.0/24"}], "ipv6_prefixes": [{"ipv6_prefix": "2001:db8::/32"}]}
EOF
  local url_root url
  url_root="$(_url_root "$TMP_DIR")"
  url="file://$url_root/ranges.json"

  local calls_file="$TMP_DIR/fetchcalls.log"; : > "$calls_file"
  _list_state_fetch() {
    echo "1" >> "$calls_file"
    local url="$1" out_tmp="$2" headers_file="$3"
    curl "$url" -o "$out_tmp" -D "$headers_file" -sfL -w '%{http_code}'
  }

  local out_v4="$TMP_DIR/out_v4.list" out_v6="$TMP_DIR/out_v6.list"
  fetch_category_content "aws_ipv4" "$url" "" "prefixes.ip_prefix" "$STATE_FILE" 0 "$out_v4" "$RAW_DIR" >/dev/null
  rm -f "$TMP_DIR/ranges.json"
  fetch_category_content "aws_ipv6" "$url" "" "ipv6_prefixes.ipv6_prefix" "$STATE_FILE" 0 "$out_v6" "$RAW_DIR" >/dev/null

  assert_eq "198.51.100.0/24" "$(cat "$out_v4")"
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/32" "$(cat "$out_v6")"
  assert_eq "1" "$(wc -l < "$calls_file" | tr -d '[:space:]')" "only one fetch for the shared URL"
}

test_fetch_category_content_shares_one_conditional_call_when_both_categories_unchanged() {
  # Both categories already have matching prior state for the shared URL;
  # the first resolves via a real (304) conditional request, the second
  # must reuse that memo rather than issuing its own.
  _stub_fetch_200 '{"prefixes": [{"ip_prefix": "10.0.0.0/24"}], "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:1::/32"}]}'
  local seed_v4="$TMP_DIR/seed_v4.list" seed_v6="$TMP_DIR/seed_v6.list"
  fetch_category_content "aws_ipv4" "https://example.com/ranges.json" "" "prefixes.ip_prefix" \
    "$STATE_FILE" 0 "$seed_v4" "$RAW_DIR" >/dev/null
  _category_reset_url_memos
  fetch_category_content "aws_ipv6" "https://example.com/ranges.json" "" "ipv6_prefixes.ipv6_prefix" \
    "$STATE_FILE" 0 "$seed_v6" "$RAW_DIR" >/dev/null

  _category_reset_url_memos
  local calls_file="$TMP_DIR/fetchcalls.log"; : > "$calls_file"
  _list_state_fetch() {
    echo "1" >> "$calls_file"
    echo "304"
  }

  local out_v4="$TMP_DIR/out_v4.list" out_v6="$TMP_DIR/out_v6.list"
  local rc1=0 rc2=0
  fetch_category_content "aws_ipv4" "https://example.com/ranges.json" "" "prefixes.ip_prefix" \
    "$STATE_FILE" 0 "$out_v4" "$RAW_DIR" || rc1=$?
  fetch_category_content "aws_ipv6" "https://example.com/ranges.json" "" "ipv6_prefixes.ipv6_prefix" \
    "$STATE_FILE" 0 "$out_v6" "$RAW_DIR" || rc2=$?

  assert_status 2 "$rc1"
  assert_status 2 "$rc2"
  assert_eq "1" "$(wc -l < "$calls_file" | tr -d '[:space:]')" "only one conditional call for both categories"
}

test_fetch_category_content_new_category_sharing_an_unchanged_url_still_gets_real_content() {
  # aws_ipv4 already has matching prior state (resolves to a 304 this
  # run); aws_ipv6 is being synced for the first time (no prior state) and
  # shares the same URL - it must still get real content via a
  # supplemental fetch, not silently inherit "unchanged".
  cat > "$TMP_DIR/ranges.json" <<'EOF'
{"prefixes": [{"ip_prefix": "198.51.100.0/24"}], "ipv6_prefixes": [{"ipv6_prefix": "2001:db8::/32"}]}
EOF
  local url_root url
  url_root="$(_url_root "$TMP_DIR")"
  url="file://$url_root/ranges.json"

  # Seed aws_ipv4's prior state only.
  local seed="$TMP_DIR/seed.list"
  _stub_fetch_200 '{"prefixes": [{"ip_prefix": "10.0.0.0/24"}]}'
  fetch_category_content "aws_ipv4" "$url" "" "prefixes.ip_prefix" "$STATE_FILE" 0 "$seed" "$RAW_DIR" >/dev/null

  _category_reset_url_memos
  local calls_file="$TMP_DIR/fetchcalls.log"; : > "$calls_file"
  _list_state_fetch() {
    echo "1" >> "$calls_file"
    local url="$1" out_tmp="$2" headers_file="$3"; shift 3
    # aws_ipv4's conditional request is genuinely unchanged;
    # aws_ipv6's later unconditional fetch must get real content.
    if [[ "$*" == *If-* ]]; then
      echo "304"
    else
      curl "$url" -o "$out_tmp" -D "$headers_file" -sfL -w '%{http_code}'
    fi
  }

  local out_v4="$TMP_DIR/out_v4.list" out_v6="$TMP_DIR/out_v6.list"
  local rc1=0 rc2=0
  fetch_category_content "aws_ipv4" "$url" "" "prefixes.ip_prefix" "$STATE_FILE" 0 "$out_v4" "$RAW_DIR" || rc1=$?
  fetch_category_content "aws_ipv6" "$url" "" "ipv6_prefixes.ipv6_prefix" "$STATE_FILE" 0 "$out_v6" "$RAW_DIR" || rc2=$?

  assert_status 2 "$rc1"
  assert_status 0 "$rc2"
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/32" "$(cat "$out_v6")"
  assert_eq "2" "$(wc -l < "$calls_file" | tr -d '[:space:]')" "aws_ipv4's 304 plus aws_ipv6's supplemental fetch"

  # A third category sharing the URL must now reuse aws_ipv6's fetch
  # rather than hitting the network a third time.
  local out_third="$TMP_DIR/out_third.list" rc3=0
  fetch_category_content "some_other_cat" "$url" "" "prefixes.ip_prefix" "$STATE_FILE" 0 "$out_third" "$RAW_DIR" || rc3=$?
  assert_status 0 "$rc3"
  assert_eq "198.51.100.0/24" "$(cat "$out_third")"
  assert_eq "2" "$(wc -l < "$calls_file" | tr -d '[:space:]')" "no third network call"
}

test_fetch_category_content_does_not_reuse_a_304_given_for_other_validators() {
  # cat_b shares cat_a's url but last processed an older version of it. The
  # 304 cat_a gets for the newer version says nothing about cat_b's.
  local url="https://example.com/shared.txt"
  list_state_set_entry "$STATE_FILE" cat_a "$url" cat "" "" '"v2"' "1 1"
  list_state_set_entry "$STATE_FILE" cat_b "$url" cat "" "" '"v1"' "2 2"
  _list_state_fetch() {
    local out_tmp="$2"; shift 4
    if [[ "$*" == *'"v2"'* ]]; then echo "304"; return 0; fi
    echo "198.51.100.1" > "$out_tmp"
    echo "200"
  }
  local rc1=0 rc2=0
  fetch_category_content cat_a "$url" cat "" "$STATE_FILE" 0 "$TMP_DIR/a.list" "$RAW_DIR" || rc1=$?
  fetch_category_content cat_b "$url" cat "" "$STATE_FILE" 0 "$TMP_DIR/b.list" "$RAW_DIR" || rc2=$?
  assert_status 2 "$rc1"
  assert_status 0 "$rc2" "cat_b must fetch the content it has not seen"
  assert_eq "198.51.100.1" "$(cat "$TMP_DIR/b.list")"
}

test_extraction_accepts_a_pipeline_that_stops_reading_early() {
  # "head" and "grep -m" need only part of their input; that must not make
  # the command before them count as failed (pipefail).
  awk 'BEGIN { for (i = 0; i < 200000; i++) print "198.51.100.7" }' > "$TMP_DIR/big.txt"
  local rc pipeline
  for pipeline in "cat | head -n 5" "cat | grep -m 5 198"; do
    rc=0
    _extract_and_normalize u "$TMP_DIR/big.txt" "$pipeline" "" "$TMP_DIR/out.txt" || rc=$?
    assert_status 0 "$rc" "$pipeline"
    assert_eq "198.51.100.7" "$(cat "$TMP_DIR/out.txt")"
    # Again with SIGPIPE ignored, as under systemd and on CI runners.
    rc=0
    ( trap '' PIPE
      _extract_and_normalize u "$TMP_DIR/big.txt" "$pipeline" "" "$TMP_DIR/out.txt" ) || rc=$?
    assert_status 0 "$rc" "$pipeline, SIGPIPE ignored"
    assert_eq "198.51.100.7" "$(cat "$TMP_DIR/out.txt")"
  done
}

test_extraction_fails_when_a_command_before_head_fails() {
  echo "198.51.100.7" > "$TMP_DIR/in.txt"
  local rc=0
  _extract_and_normalize u "$TMP_DIR/in.txt" "grep nothing-matches | head -n 5" "" "$TMP_DIR/out.txt" 2>/dev/null || rc=$?
  assert_status 1 "$rc"
}

test_extraction_still_fails_when_a_preprocess_command_fails() {
  echo "198.51.100.7" > "$TMP_DIR/in.txt"
  local rc=0
  _extract_and_normalize u "$TMP_DIR/in.txt" "grep nothing-matches" "" "$TMP_DIR/out.txt" 2>/dev/null || rc=$?
  assert_status 1 "$rc"
}

test_extraction_survives_bytes_that_are_not_valid_utf8() {
  # macOS's awk/cut/tr abort on these in a UTF-8 locale.
  printf '# caf\351\n198.51.100.7 x\n' > "$TMP_DIR/latin1.txt"
  local rc=0
  LC_ALL=en_US.UTF-8 _extract_and_normalize u "$TMP_DIR/latin1.txt" "cut -d' ' -f1" "" "$TMP_DIR/out.txt" || rc=$?
  assert_status 0 "$rc"
  assert_eq "198.51.100.7" "$(cat "$TMP_DIR/out.txt")"
}

test_sync_list_category_keeps_a_unifi_site_that_is_not_in_the_file() {
  # resolve_site may be unable to save unifi_site; the value it resolved
  # must still reach the API calls.
  unifi_replace_firewall_group() { jq -r '.unifi_site' <<<"$1" >> "$CALLS_LOG"; }
  local site
  site=$(_site_json | jq -c '. + {unifi_site: "resolved"}')
  echo "198.51.100.1" > "$TMP_DIR/processed.list"
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$TMP_DIR/processed.list" >/dev/null
  assert_eq "resolved" "$(cat "$CALLS_LOG")"
}

test_fetch_category_content_config_edit_forces_a_real_fetch_despite_stored_state() {
  _stub_fetch_200 "198.51.100.1"
  local out1="$TMP_DIR/out1.list"
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out1" "$RAW_DIR" >/dev/null

  # json_path changed for the same category - despite prior state
  # existing, this must be treated as "no usable prior state" (a
  # conditional request using the OLD url's validators against a
  # different extraction would be meaningless), so the stub must receive
  # an unconditional request.
  _category_reset_url_memos
  ARGS_FILE="$TMP_DIR/args.log"; : > "$ARGS_FILE"
  _list_state_fetch() {
    local url="$1" out_tmp="$2" headers_file="$3"; shift 3
    echo "$*" >> "$ARGS_FILE"
    echo '{"prefixes":[{"ip_prefix":"203.0.113.0/24"}]}' > "$out_tmp"
    printf 'HTTP/1.1 200 OK\r\n\r\n' > "$headers_file"
    echo "200"
  }
  local out2="$TMP_DIR/out2.list" rc=0
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "" "prefixes.ip_prefix" \
    "$STATE_FILE" 0 "$out2" "$RAW_DIR" || rc=$?

  assert_status 0 "$rc"
  assert_eq "203.0.113.0/24" "$(cat "$out2")"
  assert_not_contains "$(cat "$ARGS_FILE")" "If-"
}

test_fetch_category_content_fails_cleanly_on_network_error_with_no_prior_state() {
  _list_state_fetch() { return 6; }
  local out="$TMP_DIR/out.list" rc=0
  fetch_category_content "firehol_level1" "https://example.com/unreachable.txt" "cat" "" \
    "$STATE_FILE" 0 "$out" "$RAW_DIR" 2>/dev/null || rc=$?
  assert_status 1 "$rc"
  assert_file_not_exists "$out"
}

test_fetch_category_content_fails_on_network_error_even_with_prior_state() {
  # No stale-copy fallback: since no content is persisted between runs
  # any more, a fetch failure always just skips this category this run -
  # the same as any other fetch failure - rather than reusing an old copy.
  _stub_fetch_200 "198.51.100.1"
  local out1="$TMP_DIR/out1.list"
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out1" "$RAW_DIR" >/dev/null

  _category_reset_url_memos
  _list_state_fetch() { return 28; }
  local out2="$TMP_DIR/out2.list" rc=0
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out2" "$RAW_DIR" 2>/dev/null || rc=$?
  assert_status 1 "$rc"
  assert_file_not_exists "$out2"
}

test_fetch_category_content_leaves_out_file_read_only() {
  _skip_if_no_posix_perms() {
    local probe
    probe=$(mktemp)
    chmod 700 "$probe" 2>/dev/null
    local mode
    mode=$(stat -c '%a' "$probe" 2>/dev/null || stat -f '%Lp' "$probe" 2>/dev/null)
    rm -f "$probe"
    [[ "$mode" == "700" ]]
  }
  _skip_if_no_posix_perms || return 0

  _stub_fetch_200 "198.51.100.1"
  local out="$TMP_DIR/out.list"
  fetch_category_content "firehol_level1" "https://example.com/a.txt" "cat" "" \
    "$STATE_FILE" 0 "$out" "$RAW_DIR" >/dev/null
  local mode
  mode=$(stat -c '%a' "$out" 2>/dev/null || stat -f '%Lp' "$out" 2>/dev/null)
  assert_eq "444" "$mode"
}

test_fetch_category_content_rejects_a_dangerous_preprocess_before_any_network_call() {
  local calls_file="$TMP_DIR/fetchcalls.log"; : > "$calls_file"
  _list_state_fetch() { echo "1" >> "$calls_file"; echo "200"; }
  local out="$TMP_DIR/out.list" output rc=0
  output=$(fetch_category_content "firehol_level1" "https://example.com/a.txt" \
    "cut -f1; touch $TMP_DIR/pwned" "" "$STATE_FILE" 0 "$out" "$RAW_DIR" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "Refusing to sync"
  assert_file_not_exists "$TMP_DIR/pwned"
  assert_eq "0" "$(wc -l < "$calls_file" | tr -d '[:space:]')" "no network call for a rejected pipeline"
}

# --- _parse_sync_args ---

test_parse_sync_args_with_no_args() {
  _parse_sync_args
  assert_eq "" "$_PARSED_SITE_NAME"
  assert_eq "0" "$_PARSED_FORCE"
}

test_parse_sync_args_site_name_only() {
  _parse_sync_args "Main Site"
  assert_eq "Main Site" "$_PARSED_SITE_NAME"
  assert_eq "0" "$_PARSED_FORCE"
}

test_parse_sync_args_force_only() {
  _parse_sync_args --force
  assert_eq "" "$_PARSED_SITE_NAME"
  assert_eq "1" "$_PARSED_FORCE"
}

test_parse_sync_args_site_name_then_force() {
  _parse_sync_args "Main Site" --force
  assert_eq "Main Site" "$_PARSED_SITE_NAME"
  assert_eq "1" "$_PARSED_FORCE"
}

test_parse_sync_args_force_then_site_name() {
  _parse_sync_args --force "Main Site"
  assert_eq "Main Site" "$_PARSED_SITE_NAME"
  assert_eq "1" "$_PARSED_FORCE"
}

test_parse_sync_args_rejects_unknown_flag() {
  local rc=0 output
  output=$(_parse_sync_args --bogus 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "Unknown option"
}

test_parse_sync_args_rejects_two_positional_arguments() {
  local rc=0 output
  output=$(_parse_sync_args "Site A" "Site B" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "Unexpected extra argument"
}

# --- ensure_min_groups / sync_list_category (processed_file based) ---

test_ensure_min_groups_creates_missing_groups_and_persists_them() {
  local site
  site=$(_site_json)
  ensure_min_groups "$site" cloudflare_ipv4 "Cloudflare IPv4" address-group 2 >/dev/null

  assert_eq "2" "$(jq '.groups.cloudflare_ipv4 | length' "$SITE_FILE")"
  assert_eq "Cloudflare IPv4" "$(jq -r '.groups.cloudflare_ipv4[0].group_name' "$SITE_FILE")"
  assert_eq "Cloudflare IPv4 2" "$(jq -r '.groups.cloudflare_ipv4[1].group_name' "$SITE_FILE")"
}

test_ensure_min_groups_does_not_persist_a_group_when_creation_fails() {
  # If the UniFi API rejects group creation (e.g. a name conflict), we must
  # NOT write anything into the site's groups registry - otherwise the next
  # run would think a group_id exists that was never actually created (or
  # worse, silently reuses a real pre-existing group it doesn't own).
  unifi_create_firewall_group() { return 1; }
  local site rc=0
  site=$(_site_json)
  ensure_min_groups "$site" cloudflare_ipv4 "Cloudflare IPv4" address-group 1 >/dev/null 2>&1 || rc=$?
  assert_status 1 "$rc"
  assert_eq "null" "$(jq -r '.groups.cloudflare_ipv4 // "null"' "$SITE_FILE")"
}

test_ensure_min_groups_fails_when_a_created_group_cannot_be_persisted() {
  # The group already exists on the controller at this point; silently
  # dropping its registration would make the next run create a duplicate.
  append_group() { return 1; }
  local site rc=0 output
  site=$(_site_json)
  output=$(ensure_min_groups "$site" cloudflare_ipv4 "Cloudflare IPv4" address-group 1 2>&1 >/dev/null) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "could not save it"
}

test_sync_list_category_does_not_persist_a_group_when_creation_fails() {
  unifi_create_firewall_group() { return 1; }
  local processed="$TMP_DIR/processed.list"
  printf '198.51.100.1\n' > "$processed"
  local site rc=0
  site=$(_site_json)
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" >/dev/null 2>&1 || rc=$?
  assert_status 1 "$rc"
  assert_eq "null" "$(jq -r '.groups.testcat // "null"' "$SITE_FILE")"
  assert_eq "0" "$(wc -l < "$CALLS_LOG" | tr -d '[:space:]')"
}

test_sync_list_category_fails_when_pushing_members_fails() {
  # Regression test: sync_list_category used to ignore
  # unifi_replace_firewall_group's return value entirely - its own return
  # status was just whatever `rm -rf "$workdir"` happened to return
  # (almost always 0), so a push failure (e.g. a TLS pin mismatch, or any
  # other API error) was silently reported as a successful sync. This is
  # what sync_lists.sh's own exit status - what a cron job checks to
  # notice a bad run - depends on.
  unifi_replace_firewall_group() { return 1; }
  local processed="$TMP_DIR/processed.list"
  printf '198.51.100.1\n' > "$processed"
  local site rc=0
  site=$(_site_json)
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" >/dev/null 2>&1 || rc=$?
  assert_status 1 "$rc"
}

test_sync_list_category_still_pushes_remaining_groups_after_one_fails() {
  # A failure on one group's push must not stop the rest from being
  # attempted - only the overall pass/fail result changes.
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 2, "groups": {}}
EOF
  unifi_replace_firewall_group() {
    local group_id="$2" name="$3" group_type="$4" members_file="$5"
    echo "$group_id|$name|$group_type" >> "$CALLS_LOG"
    [[ "$name" == "Test Cat-1" ]] && return 1
    return 0
  }
  local processed="$TMP_DIR/processed.list"
  printf '198.51.100.1\n203.0.113.0/24\n2001:db8::1\n' > "$processed"
  local site rc=0
  site=$(_site_json)
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" >/dev/null 2>&1 || rc=$?
  assert_status 1 "$rc"
  grep -q "^gid-Test-Cat-1|Test Cat-1|address-group$" "$CALLS_LOG"
  grep -q "^gid-Test-Cat-2|Test Cat-2|address-group$" "$CALLS_LOG"
}

test_ensure_min_groups_is_a_noop_when_enough_groups_exist() {
  local site
  site=$(_site_json)
  ensure_min_groups "$site" cloudflare_ipv4 "Cloudflare IPv4" address-group 1 >/dev/null
  site=$(_site_json)
  ensure_min_groups "$site" cloudflare_ipv4 "Cloudflare IPv4" address-group 1 >/dev/null
  assert_eq "1" "$(jq '.groups.cloudflare_ipv4 | length' "$SITE_FILE")"
}

test_sync_list_category_pushes_into_a_single_group_when_it_fits() {
  local processed="$TMP_DIR/processed.list"
  printf '198.51.100.1\n203.0.113.0/24\n2001:db8::1\n' > "$processed"
  local site
  site=$(_site_json)
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" >/dev/null 2>&1

  assert_eq "1" "$(jq '.groups.testcat | length' "$SITE_FILE")"
  assert_eq "1" "$(wc -l < "$CALLS_LOG" | tr -d '[:space:]')"
  grep -q "^gid-Test-Cat-1|Test Cat-1|address-group|3$" "$CALLS_LOG"
}

test_sync_list_category_splits_into_multiple_groups_over_the_limit() {
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 2, "groups": {}}
EOF
  local processed="$TMP_DIR/processed.list"
  printf '198.51.100.1\n203.0.113.0/24\n2001:db8::1\n' > "$processed"
  local site
  site=$(_site_json)
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" >/dev/null 2>&1

  # 3 normalized entries, 2 max per group -> 2 groups (2 + 1)
  assert_eq "2" "$(jq '.groups.testcat | length' "$SITE_FILE")"
  grep -q "^gid-Test-Cat-1|Test Cat-1|address-group|2$" "$CALLS_LOG"
  grep -q "^gid-Test-Cat-2|Test Cat-2|address-group|1$" "$CALLS_LOG"
}

test_sync_list_category_overflows_a_no_percent_d_template_into_a_numbered_group() {
  # A category whose name_template has no %d (e.g. "Firehol Webserver", a
  # single-group category by convention) still splits correctly if its
  # source ever exceeds one group's worth of entries: the overflow lands
  # in an automatically-created, automatically-numbered second group
  # ("Firehol Webserver 2" - see _group_name_from_template's fallback),
  # not silently dropped or crammed into the first group.
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 2, "groups": {}}
EOF
  local processed="$TMP_DIR/processed.list"
  printf '198.51.100.1\n203.0.113.0/24\n2001:db8::1\n' > "$processed"
  local site
  site=$(_site_json)
  sync_list_category "$site" firehol_webserver "Firehol Webserver" address-group 1 "$processed" >/dev/null 2>&1

  assert_eq "2" "$(jq '.groups.firehol_webserver | length' "$SITE_FILE")"
  assert_eq "Firehol Webserver" "$(jq -r '.groups.firehol_webserver[0].group_name' "$SITE_FILE")"
  assert_eq "Firehol Webserver 2" "$(jq -r '.groups.firehol_webserver[1].group_name' "$SITE_FILE")"
  grep -q "^gid-Firehol-Webserver|Firehol Webserver|address-group|2$" "$CALLS_LOG"
  grep -q "^gid-Firehol-Webserver-2|Firehol Webserver 2|address-group|1$" "$CALLS_LOG"
}

test_sync_list_category_empties_extra_groups_when_list_shrinks() {
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "groups": {"testcat": [
  {"group_id": "gid-a", "group_name": "Test Cat-1", "group_type": "address-group"},
  {"group_id": "gid-b", "group_name": "Test Cat-2", "group_type": "address-group"}
]}}
EOF
  local processed="$TMP_DIR/processed.list"
  printf '198.51.100.1\n203.0.113.0/24\n2001:db8::1\n' > "$processed"
  local site
  site=$(_site_json)
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" >/dev/null 2>&1

  assert_eq "2" "$(jq '.groups.testcat | length' "$SITE_FILE")"
  grep -q "^gid-a|Test Cat-1|address-group|3$" "$CALLS_LOG"
  grep -q "^gid-b|Test Cat-2|address-group|0$" "$CALLS_LOG"
}

test_sync_list_category_initial_creation_ignores_auto_expand_groups_setting() {
  # A category's very first sync must create however many groups its
  # starting content needs, even with auto_expand_groups false everywhere
  # (its default) - the setting only ever caps *later* growth past groups
  # that already exist (see effective_auto_expand_groups's doc comment).
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 2, "auto_expand_groups": false, "groups": {}}
EOF
  local processed="$TMP_DIR/processed.list"
  printf '192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n192.0.2.5\n' > "$processed"
  local site
  site=$(_site_json)
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" >/dev/null 2>&1

  assert_eq "3" "$(jq '.groups.testcat | length' "$SITE_FILE")"
  assert_eq "5" "$(awk -F'|' '{sum+=$4} END{print sum}' "$CALLS_LOG")"
}

test_sync_list_category_caps_growth_and_drops_overflow_by_default() {
  # Neither the site nor the list entry sets auto_expand_groups - both
  # default to false, so this is the out-of-the-box behavior: no new group,
  # overflow dropped.
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 2, "groups": {"testcat": [
  {"group_id": "gid-a", "group_name": "Test Cat-1", "group_type": "address-group"},
  {"group_id": "gid-b", "group_name": "Test Cat-2", "group_type": "address-group"}
]}}
EOF
  local processed="$TMP_DIR/processed.list"
  printf '192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n192.0.2.5\n192.0.2.6\n' > "$processed"
  local site output rc=0
  site=$(_site_json)
  output=$(sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" 2>&1) || rc=$?

  assert_status 0 "$rc"
  assert_contains "$output" "[WARN]"
  assert_contains "$output" "dropping 2 entries"
  # Still exactly the 2 pre-existing groups - no third group created.
  assert_eq "2" "$(jq '.groups.testcat | length' "$SITE_FILE")"
  assert_eq "4" "$(awk -F'|' '{sum+=$4} END{print sum}' "$CALLS_LOG")"
  grep -q "^gid-a|Test Cat-1|address-group|2$" "$CALLS_LOG"
  grep -q "^gid-b|Test Cat-2|address-group|2$" "$CALLS_LOG"
}

test_sync_list_category_expands_only_when_site_and_list_are_both_true() {
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 2, "auto_expand_groups": true, "groups": {"testcat": [
  {"group_id": "gid-a", "group_name": "Test Cat-1", "group_type": "address-group"},
  {"group_id": "gid-b", "group_name": "Test Cat-2", "group_type": "address-group"}
]}}
EOF
  local processed="$TMP_DIR/processed.list"
  printf '192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n192.0.2.5\n192.0.2.6\n' > "$processed"
  local site
  site=$(_site_json)
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" "true" >/dev/null 2>&1

  assert_eq "3" "$(jq '.groups.testcat | length' "$SITE_FILE")"
  assert_eq "6" "$(awk -F'|' '{sum+=$4} END{print sum}' "$CALLS_LOG")"
}

test_sync_list_category_stays_capped_when_only_site_is_true() {
  # Site opts in, but this category's own list entry doesn't (defaults to
  # false) - the AND means it still stays capped, unlike an "override" rule
  # where the site's true would have been enough on its own.
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 2, "auto_expand_groups": true, "groups": {"testcat": [
  {"group_id": "gid-a", "group_name": "Test Cat-1", "group_type": "address-group"},
  {"group_id": "gid-b", "group_name": "Test Cat-2", "group_type": "address-group"}
]}}
EOF
  local processed="$TMP_DIR/processed.list"
  printf '192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n192.0.2.5\n192.0.2.6\n' > "$processed"
  local site output rc=0
  site=$(_site_json)
  output=$(sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" 2>&1) || rc=$?

  assert_status 0 "$rc"
  assert_contains "$output" "dropping 2 entries"
  assert_eq "2" "$(jq '.groups.testcat | length' "$SITE_FILE")"
  assert_eq "4" "$(awk -F'|' '{sum+=$4} END{print sum}' "$CALLS_LOG")"
}

test_sync_list_category_stays_capped_when_only_list_is_true() {
  # This category opts in, but the site itself doesn't (defaults to false)
  # - same AND, same result: still capped.
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 2, "groups": {"testcat": [
  {"group_id": "gid-a", "group_name": "Test Cat-1", "group_type": "address-group"},
  {"group_id": "gid-b", "group_name": "Test Cat-2", "group_type": "address-group"}
]}}
EOF
  local processed="$TMP_DIR/processed.list"
  printf '192.0.2.1\n192.0.2.2\n192.0.2.3\n192.0.2.4\n192.0.2.5\n192.0.2.6\n' > "$processed"
  local site output rc=0
  site=$(_site_json)
  output=$(sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" "true" 2>&1) || rc=$?

  assert_status 0 "$rc"
  assert_contains "$output" "dropping 2 entries"
  assert_eq "2" "$(jq '.groups.testcat | length' "$SITE_FILE")"
  assert_eq "4" "$(awk -F'|' '{sum+=$4} END{print sum}' "$CALLS_LOG")"
}

test_effective_auto_expand_groups_requires_both_site_and_list_true() {
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "auto_expand_groups": true, "groups": {}}
EOF
  local site
  site=$(_site_json)
  assert_eq "true" "$(effective_auto_expand_groups "$site" "true")"
  assert_eq "false" "$(effective_auto_expand_groups "$site" "false")"
  assert_eq "false" "$(effective_auto_expand_groups "$site" "")"
}

test_effective_auto_expand_groups_false_when_site_is_false_even_if_list_is_true() {
  cat > "$SITE_FILE" <<'EOF'
{"name": "Test Site", "host": "https://10.0.0.1", "api_key": "k", "auto_expand_groups": false, "groups": {}}
EOF
  local site
  site=$(_site_json)
  assert_eq "false" "$(effective_auto_expand_groups "$site" "true")"
}

test_effective_auto_expand_groups_defaults_to_false_when_neither_is_set() {
  local site
  site=$(_site_json)
  assert_eq "false" "$(effective_auto_expand_groups "$site" "")"
}

test_sync_list_category_leaves_chunk_files_read_only() {
  _skip_if_no_posix_perms() {
    local probe
    probe=$(mktemp)
    chmod 700 "$probe" 2>/dev/null
    local mode
    mode=$(stat -c '%a' "$probe" 2>/dev/null || stat -f '%Lp' "$probe" 2>/dev/null)
    rm -f "$probe"
    [[ "$mode" == "700" ]]
  }
  _skip_if_no_posix_perms || return 0

  # sync_list_category cleans up its chunk workdir before returning, so
  # this stubs unifi_replace_firewall_group to check the mode of the
  # member file it's handed, at the moment it's handed it.
  local modes_file="$TMP_DIR/modes.log"; : > "$modes_file"
  unifi_replace_firewall_group() {
    local members_file="$5"
    local mode
    mode=$(stat -c '%a' "$members_file" 2>/dev/null || stat -f '%Lp' "$members_file" 2>/dev/null)
    echo "$mode" >> "$modes_file"
  }

  local processed="$TMP_DIR/processed.list"
  printf '198.51.100.1\n203.0.113.0/24\n' > "$processed"
  local site
  site=$(_site_json)
  sync_list_category "$site" testcat "Test Cat-%d" address-group 1 "$processed" >/dev/null 2>&1

  assert_eq "444" "$(cat "$modes_file")"
}
