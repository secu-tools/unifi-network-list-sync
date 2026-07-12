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
# Scans candidate names 1, 2, 3, ... (via _group_name_from_template - the
# same naming rule sync_lists.sh uses) against remote_groups_json (the
# ".data" array from unifi_list_firewall_groups) for exact
# (name, group_type) matches. Stops at the first number with no match -
# never skips a gap, and a wrong group_type counts as no match.
#
# Prints a compact JSON array of {group_id, group_name, group_type} for
# every contiguous match, or "[]" (never fatal).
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
