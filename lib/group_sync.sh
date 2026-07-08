#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Matches already-existing UniFi firewall groups (created by hand, or by
# another tool, before adopting this project) to a lists.json category by
# name and group_type, so sync_groups.sh can register them into a site's
# config file without sync_lists.sh ever needing to create them itself.

_GROUP_SYNC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_GROUP_SYNC_DIR/shell_compat.sh"
source "$_GROUP_SYNC_DIR/list_sync.sh"

# scan_category_groups <remote_groups_json> <name_template> <group_type>
# remote_groups_json: a compact JSON array of firewall group objects (as
# returned by unifi_list_firewall_groups's ".data" - only their "name" and
# "group_type" fields matter here).
#
# Scans candidate names 1, 2, 3, ... (via lib/list_sync.sh's
# _group_name_from_template - the exact same naming rule sync_lists.sh
# itself uses, so what's found here always matches what sync_lists.sh
# would expect) against remote_groups_json for an exact (name, group_type)
# match. Stops at the very first number with no match - never skips a gap
# to look further - so "Firehol Level 1-1", "-2", "-3" found but "-4"
# missing stops at 3, even if "-5" happens to exist on the controller. A
# name that matches but with the wrong group_type counts as "no match"
# too, and also stops the scan there.
#
# Prints a compact JSON array of {group_id, group_name, group_type} for
# every contiguous match found, in numbering order - "[]" (never fatal) if
# there wasn't even a match for the first candidate name.
scan_category_groups() {
  local remote_groups_json="$1" name_template="$2" group_type="$3"
  local n=0 name gid matches="[]"
  while :; do
    n=$((n + 1))
    name=$(_group_name_from_template "$name_template" "$n")
    gid=$(jq -r --arg name "$name" --arg type "$group_type" \
      '[.[] | select(.name == $name and .group_type == $type)][0]._id // empty' \
      <<<"$remote_groups_json" 2>/dev/null)
    [[ -z "$gid" ]] && break
    matches=$(jq -c --arg gid "$gid" --arg name "$name" --arg type "$group_type" \
      '. + [{group_id: $gid, group_name: $name, group_type: $type}]' <<<"$matches")
  done
  echo "$matches"
}
