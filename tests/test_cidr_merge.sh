#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Tests for lib/cidr_merge.sh - lossless CIDR aggregation. The invariant
# under test everywhere: the output covers EXACTLY the same addresses as
# the input (nothing added, nothing dropped), using the minimal number of
# CIDR blocks. Input is always in ip_sort output format (normalized,
# masked, sorted - see lib/ip_sort.sh), which is the only format
# cidr_aggregate is ever fed in the real pipeline.

source "$ROOT_DIR/lib/cidr_merge.sh"
source "$ROOT_DIR/lib/ip_sort.sh"

setup() {
  TMP_DIR="$(mktemp -d)"
}

teardown() {
  rm -rf "$TMP_DIR"
}

_aggregate() {
  printf '%s\n' "$@" | cidr_aggregate
}

# Expands small IPv4 CIDRs (prefix >= 16) into one address per line, for
# exactness round-trips: expand(input) must equal expand(aggregate(input))
# as a set.
_expand_v4() {
  awk '
  {
    slash = index($0, "/")
    if (slash > 0) { ip = substr($0, 1, slash - 1); p = substr($0, slash + 1) + 0 }
    else { ip = $0; p = 32 }
    split(ip, o, ".")
    n = o[1] * 16777216 + o[2] * 65536 + o[3] * 256 + o[4]
    cnt = 2 ^ (32 - p)
    for (i = 0; i < cnt; i++) {
      v = n + i
      printf "%d.%d.%d.%d\n", int(v / 16777216) % 256, int(v / 65536) % 256, int(v / 256) % 256, v % 256
    }
  }' | sort -u
}

# --- IPv4 ---

test_merges_two_adjacent_halves_into_the_parent_block() {
  assert_eq "10.0.0.0/24" "$(_aggregate "10.0.0.0/25" "10.0.0.128/25")"
}

test_merges_a_long_run_of_blocks_into_one_supernet() {
  # 10.0.0.0/16 through 10.255.0.0/16 (256 blocks) cover exactly 10.0.0.0/8.
  local input i
  input=$(for (( i = 0; i < 256; i++ )); do echo "10.$i.0.0/16"; done)
  assert_eq "10.0.0.0/8" "$(cidr_aggregate <<<"$input")"
}

test_does_not_bridge_a_gap() {
  local output
  output=$(_aggregate "10.0.0.0/25" "10.0.1.0/25")
  assert_eq "10.0.0.0/25
10.0.1.0/25" "$output"
}

test_covers_a_misaligned_range_with_minimal_blocks() {
  # 10.0.0.1 through 10.0.0.3 cannot be one CIDR; the minimal exact cover
  # is a /32 plus a /31 - and 10.0.0.0 must NOT sneak in.
  local output
  output=$(_aggregate "10.0.0.1" "10.0.0.2" "10.0.0.3")
  assert_eq "10.0.0.1
10.0.0.2/31" "$output"
}

test_folds_a_contained_block_into_its_parent() {
  assert_eq "10.0.0.0/16" "$(_aggregate "10.0.0.0/16" "10.0.5.0/24")"
}

test_folds_a_partially_overlapping_block() {
  assert_eq "10.0.0.0/24" "$(_aggregate "10.0.0.0/24" "10.0.0.128/25")"
}

test_merges_two_consecutive_single_addresses_into_a_slash_31() {
  assert_eq "10.0.0.0/31" "$(_aggregate "10.0.0.0" "10.0.0.1")"
}

test_leaves_non_adjacent_entries_untouched() {
  local output
  output=$(_aggregate "1.1.1.1" "8.8.8.8" "203.0.113.0/24")
  assert_eq "1.1.1.1
8.8.8.8
203.0.113.0/24" "$output"
}

test_handles_the_top_of_the_ipv4_space() {
  # A contained entry after a block ending at 255.255.255.255 must merge
  # (this exercises the end+1 overflow guard).
  assert_eq "255.255.255.0/24" "$(_aggregate "255.255.255.0/24" "255.255.255.250")"
  assert_eq "255.255.255.254/31" "$(_aggregate "255.255.255.254" "255.255.255.255")"
}

test_merges_the_two_halves_of_the_entire_ipv4_space() {
  assert_eq "0.0.0.0/0" "$(_aggregate "0.0.0.0/1" "128.0.0.0/1")"
}

# --- IPv6 ---

test_merges_two_adjacent_ipv6_halves_into_the_parent_block() {
  local output
  output=$(_aggregate \
    "2001:0db8:0000:0000:0000:0000:0000:0000/65" \
    "2001:0db8:0000:0000:8000:0000:0000:0000/65")
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/64" "$output"
}

test_merges_adjacent_ipv6_host_addresses_into_a_slash_127() {
  local output
  output=$(_aggregate \
    "2001:0db8:0000:0000:0000:0000:0000:0000" \
    "2001:0db8:0000:0000:0000:0000:0000:0001")
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/127" "$output"
}

test_does_not_bridge_an_ipv6_gap() {
  local output
  output=$(_aggregate \
    "2001:0db8:0000:0000:0000:0000:0000:0000/64" \
    "2001:0db8:0000:0002:0000:0000:0000:0000/64")
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/64
2001:0db8:0000:0002:0000:0000:0000:0000/64" "$output"
}

test_folds_a_contained_ipv6_block_into_its_parent() {
  local output
  output=$(_aggregate \
    "2001:0db8:0000:0000:0000:0000:0000:0000/32" \
    "2001:0db8:1234:0000:0000:0000:0000:0000/48")
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/32" "$output"
}

test_never_merges_across_ipv4_and_ipv6() {
  # The very top of the IPv4 space followed by the very bottom of the IPv6
  # space is the closest the two families ever get - they must never fuse.
  local output
  output=$(_aggregate "255.255.255.255" "0000:0000:0000:0000:0000:0000:0000:0000")
  assert_eq "255.255.255.255
0000:0000:0000:0000:0000:0000:0000:0000" "$output"
}

test_does_not_falsely_merge_across_an_octet_boundary() {
  # 10.0.0.255 and 10.0.1.0 are numerically adjacent, but no single CIDR
  # covers exactly those two addresses (a /31 must start on an even
  # address) - the sweep may join them into one range, but the cover must
  # split them back out exactly.
  local output
  output=$(_aggregate "10.0.0.255" "10.0.1.0")
  assert_eq "10.0.0.255
10.0.1.0" "$output"
}

test_handles_adjacency_across_an_ipv6_limb_boundary() {
  # ...:ffff -> ...1:0 crosses a 16-bit limb boundary (exercises the
  # carry in limb_inc). Adjacent, but not alignable as one /127 since
  # ...:ffff is odd - must stay two /128s covering exactly those two.
  local output
  output=$(_aggregate \
    "2001:0db8:0000:0000:0000:0000:0000:ffff" \
    "2001:0db8:0000:0000:0000:0001:0000:0000")
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:ffff
2001:0db8:0000:0000:0000:0001:0000:0000" "$output"
}

test_merges_two_adjacent_ipv6_slash_127s_into_a_slash_126() {
  local output
  output=$(_aggregate \
    "2001:0db8:0000:0000:0000:0000:0000:0000/127" \
    "2001:0db8:0000:0000:0000:0000:0000:0002/127")
  assert_eq "2001:0db8:0000:0000:0000:0000:0000:0000/126" "$output"
}

# --- General properties ---

test_aggregation_is_idempotent() {
  local input once twice
  input=$(printf '10.0.0.4\n10.0.0.5\n10.0.0.6\n10.0.0.7\n10.0.0.8/30\n10.0.0.64/26\n10.0.0.128/25\n10.0.1.0/24\n')
  once=$(cidr_aggregate <<<"$input")
  twice=$(cidr_aggregate <<<"$once")
  assert_eq "$once" "$twice"
}

test_aggregated_output_covers_exactly_the_same_addresses() {
  # Round-trip exactness on a messy set: expand both the original and the
  # aggregated list to individual addresses and require identical sets.
  local input aggregated before after
  input=$(printf '10.0.0.4\n10.0.0.5\n10.0.0.6\n10.0.0.7\n10.0.0.8/30\n10.0.0.12/30\n10.0.0.64/26\n10.0.0.128/25\n10.0.1.0/24\n192.168.7.16/28\n192.168.7.33\n')
  aggregated=$(cidr_aggregate <<<"$input")

  before=$(_expand_v4 <<<"$input")
  after=$(_expand_v4 <<<"$aggregated")
  assert_eq "$before" "$after"

  # And it must actually compress: never more lines than the input.
  local in_count out_count
  in_count=$(wc -l <<<"$input" | tr -d '[:space:]')
  out_count=$(wc -l <<<"$aggregated" | tr -d '[:space:]')
  if (( out_count > in_count )); then
    echo "    aggregation grew the list: $in_count -> $out_count lines" >&2
    return 1
  fi
}

test_aggregates_real_ip_sort_output_end_to_end() {
  # Feed raw messy text through the real pipeline stages (ip_sort then
  # cidr_aggregate) exactly as fetch_list does.
  local output
  output=$(printf '# comment\n10.0.0.128/25\n10.0.0.0/25\n10.0.0.77\n\n2001:db8::1\n2001:db8::\n' | ip_sort | cidr_aggregate)
  assert_eq "10.0.0.0/24
2001:0db8:0000:0000:0000:0000:0000:0000/127" "$output"
}

test_empty_input_produces_empty_output() {
  local output
  output=$(printf '' | cidr_aggregate)
  assert_eq "" "$output"
}
