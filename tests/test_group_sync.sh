#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/group_sync.sh - matching already-existing UniFi
# firewall groups to a lists.json category by name and group_type (see
# sync_groups.sh).
#
# Every fixture group object below carries an "_id" (the field UniFi's API
# actually returns and unifi_list_firewall_groups/scan_category_groups
# actually read - see lib/unifi_api.sh), the same way a real
# unifi_list_firewall_groups response would; a fixture missing it would
# make a real name+group_type match look like "not found" to the scan.

source "$ROOT_DIR/lib/group_sync.sh"

test_scan_finds_a_contiguous_run_of_percent_d_names() {
  local remote='[
    {"name": "Firehol Level 1-1", "group_type": "address-group", "_id": "111111111111111111111111"},
    {"name": "Firehol Level 1-2", "group_type": "address-group", "_id": "222222222222222222222222"},
    {"name": "Firehol Level 1-3", "group_type": "address-group", "_id": "333333333333333333333333"}
  ]'
  local out
  out=$(scan_category_groups "$remote" "Firehol Level 1-%d" address-group)
  assert_eq "3" "$(jq 'length' <<<"$out")"
  assert_eq "Firehol Level 1-1" "$(jq -r '.[0].group_name' <<<"$out")"
  assert_eq "Firehol Level 1-3" "$(jq -r '.[2].group_name' <<<"$out")"
}

test_scan_stops_at_the_first_gap_even_if_a_later_number_exists() {
  # -1, -2, -3 exist, -4 does not, but -5 does - the scan must stop at 3
  # and never look past the gap at -4.
  local remote='[
    {"name": "Firehol Level 1-1", "group_type": "address-group", "_id": "111111111111111111111111"},
    {"name": "Firehol Level 1-2", "group_type": "address-group", "_id": "222222222222222222222222"},
    {"name": "Firehol Level 1-3", "group_type": "address-group", "_id": "333333333333333333333333"},
    {"name": "Firehol Level 1-5", "group_type": "address-group", "_id": "555555555555555555555555"}
  ]'
  local out
  out=$(scan_category_groups "$remote" "Firehol Level 1-%d" address-group)
  assert_eq "3" "$(jq 'length' <<<"$out")"
  assert_eq "Firehol Level 1-3" "$(jq -r '.[-1].group_name' <<<"$out")"
}

test_scan_returns_empty_array_when_the_first_candidate_name_has_no_match() {
  local remote='[{"name": "Something Else", "group_type": "address-group", "_id": "999999999999999999999999"}]'
  local out
  out=$(scan_category_groups "$remote" "Firehol Level 1-%d" address-group)
  assert_eq "[]" "$out"
}

test_scan_treats_a_group_type_mismatch_as_no_match_and_stops_there() {
  # "-1" matches by name but is the wrong group_type - must not be
  # collected, and must stop the scan there (not skip ahead to "-2").
  local remote='[
    {"name": "Firehol Level 1-1", "group_type": "ipv6-address-group", "_id": "111111111111111111111111"},
    {"name": "Firehol Level 1-2", "group_type": "address-group", "_id": "222222222222222222222222"}
  ]'
  local out
  out=$(scan_category_groups "$remote" "Firehol Level 1-%d" address-group)
  assert_eq "[]" "$out"
}

test_scan_handles_a_name_template_with_no_percent_d_as_a_single_bare_name() {
  # No %d in the template - candidate 1 is the bare template name (see
  # lib/list_sync.sh's _group_name_from_template), not "Name 1".
  local remote='[{"name": "Firehol Webserver", "group_type": "address-group", "_id": "aaaaaaaaaaaaaaaaaaaaaaaa"}]'
  local out
  out=$(scan_category_groups "$remote" "Firehol Webserver" address-group)
  assert_eq "1" "$(jq 'length' <<<"$out")"
  assert_eq "Firehol Webserver" "$(jq -r '.[0].group_name' <<<"$out")"
}

test_scan_handles_overflow_of_a_no_percent_d_template_into_numbered_names() {
  # A category whose template has no %d (e.g. "Firehol Webserver") still
  # numbers its overflow groups "Firehol Webserver 2", "Firehol Webserver 3"
  # (see _group_name_from_template's fallback) - the scan must recognize
  # those too, in order.
  local remote='[
    {"name": "Firehol Webserver", "group_type": "address-group", "_id": "aaaaaaaaaaaaaaaaaaaaaaaa"},
    {"name": "Firehol Webserver 2", "group_type": "address-group", "_id": "bbbbbbbbbbbbbbbbbbbbbbbb"},
    {"name": "Firehol Webserver 3", "group_type": "address-group", "_id": "cccccccccccccccccccccccc"}
  ]'
  local out
  out=$(scan_category_groups "$remote" "Firehol Webserver" address-group)
  assert_eq "3" "$(jq 'length' <<<"$out")"
  assert_eq "Firehol Webserver" "$(jq -r '.[0].group_name' <<<"$out")"
  assert_eq "Firehol Webserver 2" "$(jq -r '.[1].group_name' <<<"$out")"
  assert_eq "Firehol Webserver 3" "$(jq -r '.[2].group_name' <<<"$out")"
}

test_scan_does_not_confuse_a_double_digit_name_with_a_single_digit_one() {
  # "Firehol Level 1-10" existing alongside "-1" must not confuse the
  # scan into skipping ahead or miscounting - exact string matches only.
  local remote='[
    {"name": "Firehol Level 1-1", "group_type": "address-group", "_id": "111111111111111111111111"},
    {"name": "Firehol Level 1-10", "group_type": "address-group", "_id": "101010101010101010101010"}
  ]'
  local out
  out=$(scan_category_groups "$remote" "Firehol Level 1-%d" address-group)
  assert_eq "1" "$(jq 'length' <<<"$out")"
  assert_eq "Firehol Level 1-1" "$(jq -r '.[0].group_name' <<<"$out")"
}

test_scan_records_the_actual_group_id_for_each_match() {
  local remote='[{"name": "Cloudflare IPv4", "group_type": "address-group", "_id": "0123456789abcdef01234567"}]'
  local out
  out=$(scan_category_groups "$remote" "Cloudflare IPv4" address-group)
  assert_eq "0123456789abcdef01234567" "$(jq -r '.[0].group_id' <<<"$out")"
  assert_eq "address-group" "$(jq -r '.[0].group_type' <<<"$out")"
}
