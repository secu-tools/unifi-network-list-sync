#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/ip_sort.sh - the pure-awk IP/CIDR normalizer.

source "$ROOT_DIR/lib/ip_sort.sh"

test_dedupes_and_sorts_ipv4_before_ipv6() {
  local input output
  input=$'2001:db8::1\n192.168.1.1\n10.0.0.1\n192.168.1.1\n'
  output=$(printf '%s' "$input" | ip_sort 2>/dev/null)

  local -a lines
  mapfile -t lines <<<"$output"
  assert_eq "3" "${#lines[@]}" "line count"
  assert_eq "10.0.0.1" "${lines[0]}"
  assert_eq "192.168.1.1" "${lines[1]}"
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0001" "${lines[2]}"
}

test_masks_host_bits_on_misaligned_ipv4_cidr() {
  local output
  output=$(printf '10.1.2.3/24\n' | ip_sort 2>/dev/null)
  assert_eq "10.1.2.0/24" "$output"
}

test_drops_blank_lines_and_comments_without_warning() {
  local output
  output=$(printf '\n# a comment\n192.168.1.1\n' | ip_sort 2>/dev/null)
  assert_eq "192.168.1.1" "$output"
}

test_drops_semicolon_comment_lines_without_warning() {
  # Spamhaus's DROP/DROPv6 feeds use ";" (not "#") for header/footer lines,
  # e.g. "; Last updated 2026-01-01 00:00:00 UTC". These must be dropped
  # silently, the same as "#" comments, not reported as unparsable.
  local output stderr_file stderr_output
  stderr_file=$(mktemp)
  output=$(printf '; Spamhaus DROPv6 List\n2001:db8::/32\n; END\n' | ip_sort 2>"$stderr_file")
  stderr_output=$(cat "$stderr_file")
  rm -f "$stderr_file"
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/32" "$output"
  assert_empty "$stderr_output"
}

test_warns_on_unparsable_lines_without_polluting_stdout() {
  local stderr_file stdout_output stderr_output
  stderr_file=$(mktemp)
  stdout_output=$(printf '192.168.1.1\nnot-an-ip\n' | ip_sort 2>"$stderr_file")
  stderr_output=$(cat "$stderr_file")
  rm -f "$stderr_file"

  assert_eq "192.168.1.1" "$stdout_output"
  assert_contains "$stderr_output" "skipped 1 unparsable"
  assert_contains "$stderr_output" "not-an-ip"
}

test_expands_ipv6_double_colon_compression() {
  local output
  output=$(printf '::1\n' | ip_sort 2>/dev/null)
  assert_eq "0000:0000:0000:0000:0000:0000:0000:0001" "$output"
}

test_rejects_out_of_range_ipv4_prefix_and_octets() {
  local output
  output=$(printf '10.0.0.1/33\n256.1.1.1\n' | ip_sort 2>/dev/null)
  assert_empty "$output"
}

test_dedupes_exact_duplicate_cidrs() {
  local output count
  output=$(printf '203.0.113.0/24\n203.0.113.0/24\n203.0.113.5/24\n' | ip_sort 2>/dev/null)
  count=$(printf '%s\n' "$output" | wc -l | tr -d '[:space:]')
  assert_eq "1" "$count" "duplicate CIDR count after normalization"
  assert_eq "203.0.113.0/24" "$output"
}

test_ipv6_prefix_shorter_than_16_masks_correctly() {
  local output
  output=$(printf '2001:db8::/8\n' | ip_sort 2>/dev/null)
  assert_eq "2000:0000:0000:0000:0000:0000:0000:0000/8" "$output"
}

test_ipv6_uppercase_hex_is_accepted_and_lowercased() {
  local output
  output=$(printf '2001:DB8::1\n' | ip_sort 2>/dev/null)
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0001" "$output"
}

test_ipv6_and_ipv4_representations_of_same_address_both_kept() {
  # These are unrelated addresses that happen to share a textual prefix;
  # confirms IPv4 and IPv6 are never cross-matched/deduped against each other.
  local output
  output=$(printf '192.168.1.1\n0000:0000:0000:0000:0000:0000:c0a8:0101\n' | ip_sort 2>/dev/null)
  local -a lines
  mapfile -t lines <<<"$output"
  assert_eq "2" "${#lines[@]}" "line count"
}

test_ipv6_full_form_and_compressed_form_of_same_address_dedupe() {
  local output count
  output=$(printf '2001:0db8:0000:0000:0000:0000:0000:0001\n2001:db8::1\n' | ip_sort 2>/dev/null)
  count=$(printf '%s\n' "$output" | wc -l | tr -d '[:space:]')
  assert_eq "1" "$count" "same address in different forms should dedupe"
}

test_ipv6_rejects_triple_colon() {
  local output
  output=$(printf ':::1\n' | ip_sort 2>/dev/null)
  assert_empty "$output"
}

test_ipv6_rejects_multiple_double_colons() {
  local output
  output=$(printf '2001::db8::1\n' | ip_sort 2>/dev/null)
  assert_empty "$output"
}

test_ipv6_rejects_too_many_groups() {
  local output
  output=$(printf '1:2:3:4:5:6:7:8:9\n' | ip_sort 2>/dev/null)
  assert_empty "$output"
}

test_ipv6_rejects_embedded_ipv4_dotted_form() {
  # This project's ip_sort does not support the "::ffff:192.168.1.1"
  # IPv4-mapped notation - such lines are reported as unparsable rather
  # than silently mishandled.
  local output stderr_file stderr_output
  stderr_file=$(mktemp)
  output=$(printf '::ffff:192.168.1.1\n' | ip_sort 2>"$stderr_file")
  stderr_output=$(cat "$stderr_file")
  rm -f "$stderr_file"
  assert_empty "$output"
  assert_contains "$stderr_output" "skipped 1 unparsable"
}

test_ipv6_rejects_out_of_range_prefix() {
  local output
  output=$(printf '2001:db8::1/129\n' | ip_sort 2>/dev/null)
  assert_empty "$output"
}

test_ipv6_accepts_prefix_127_and_masks_last_bit() {
  local output
  output=$(printf '2001:db8::3/127\n' | ip_sort 2>/dev/null)
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0002/127" "$output"
}

test_ipv6_handles_spamhaus_dropv6_style_line_with_trailing_comment() {
  # Real Spamhaus DROPv6 lines look like "2a06:e881:1000::/32 ; SBL256894".
  # list_sync.sh strips the trailing comment via "cut -d' ' -f1" before
  # handing lines to ip_sort, so ip_sort only ever sees the CIDR itself.
  local output
  output=$(printf '2a06:e881:1000::/32\n' | cut -d' ' -f1 | ip_sort 2>/dev/null)
  assert_eq "2a06:e881:0000:0000:0000:0000:0000:0000/32" "$output"
}

test_warning_samples_are_sanitized_of_control_characters() {
  # Invalid-line samples echoed in the warning come from an untrusted
  # remote feed; raw terminal escape sequences must never reach the log.
  local stderr_file stderr_output
  stderr_file=$(mktemp)
  printf '\033[31mevil\033[0m-not-an-ip\n' | ip_sort >/dev/null 2>"$stderr_file"
  stderr_output=$(cat "$stderr_file")
  rm -f "$stderr_file"
  assert_contains "$stderr_output" "skipped 1 unparsable"
  assert_not_contains "$stderr_output" $'\033'
  assert_contains "$stderr_output" "evil"
}

test_ipv6_all_zero_groups_without_double_colon() {
  local output
  output=$(printf '0:0:0:0:0:0:0:1\n' | ip_sort 2>/dev/null)
  assert_eq "0000:0000:0000:0000:0000:0000:0000:0001" "$output"
}
