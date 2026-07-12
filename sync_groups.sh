#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Registers already-existing UniFi firewall groups into a site's config
# file, for admins who created the groups by hand (or with another tool)
# before adopting this project - so sync_lists.sh recognizes them instead
# of creating duplicates alongside them.
#
# For each category in config/lists.json, this scans the site's current
# firewall groups (via get_firewall_groups.sh's own
# unifi_list_firewall_groups) for names matching that category's
# name_template and group_type - see lib/group_sync.sh's
# scan_category_groups for the exact numbering/stopping rule. A category
# with no matching groups at all is left untouched, so a naming mismatch
# never wipes out whatever the site file already had registered.
#
# Usage: ./sync_groups.sh <site_name>
#   site_name: "name" of a site from config/sites/*.json (e.g. "DreamMachine").
#              Required - this only ever touches the one site you name,
#              never every configured site, so a naming mismatch on one
#              site can't silently change another.
#
# Safe to re-run any time: it only ever overwrites a category's group
# registry with what it just found live on the controller. It never
# creates, renames, or deletes a firewall group itself - that stays
# sync_lists.sh's job.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$SCRIPT_DIR/lib/shell_compat.sh"
source "$SCRIPT_DIR/lib/deps.sh"
source "$SCRIPT_DIR/lib/permissions.sh"
source "$SCRIPT_DIR/lib/git_verify.sh"
source "$SCRIPT_DIR/lib/config.sh"
source "$SCRIPT_DIR/lib/unifi_api.sh"
source "$SCRIPT_DIR/lib/list_sync.sh"
source "$SCRIPT_DIR/lib/group_sync.sh"

check_dependencies
check_permissions "$SCRIPT_DIR"
check_git_integrity "$SCRIPT_DIR"

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <site_name>" >&2
  exit 1
fi
SITE_NAME="$1"

SITES_DIR="$SCRIPT_DIR/config/sites"
LISTS_FILE="$SCRIPT_DIR/config/lists.json"
config_require_sites_dir "$SITES_DIR"
config_require_lists_file "$LISTS_FILE"

site=$(get_site "$SITES_DIR" "$SITE_NAME")
if [[ -z "$site" ]]; then
  echo "[ERROR] No site named \"$SITE_NAME\" found in $SITES_DIR" >&2
  exit 1
fi
site=$(resolve_site "$site") || exit 1

remote_groups_resp=$(unifi_list_firewall_groups "$site")
remote_groups_data=$(jq -c '.data // empty' <<<"$remote_groups_resp" 2>/dev/null)
if [[ -z "$remote_groups_data" ]]; then
  echo "[ERROR] Could not read firewall groups from the controller: ${remote_groups_resp:0:300}" >&2
  exit 1
fi

lists_json=$(jq -c '.lists' "$LISTS_FILE")
list_count=$(jq 'length' <<<"$lists_json")

echo "=== Site: $SITE_NAME ==="

matched_categories=0
for (( i = 0; i < list_count; i++ )); do
  entry=$(jq -c ".[$i]" <<<"$lists_json")
  category=$(jq -r '.category' <<<"$entry")
  display_name=$(jq -r '.display_name' <<<"$entry")
  name_template=$(jq -r '.name_template' <<<"$entry")
  group_type=$(jq -r '.group_type' <<<"$entry")

  matches=$(scan_category_groups "$remote_groups_data" "$name_template" "$group_type")
  count=$(jq 'length' <<<"$matches")

  if (( count == 0 )); then
    first_name=$(_group_name_from_template "$name_template" 1)
    echo "-- $display_name: no matching firewall group found (looked for '$first_name', type $group_type) - left untouched"
    continue
  fi

  set_category_groups "$site" "$category" "$matches"
  matched_categories=$((matched_categories + 1))
  echo "-- $display_name: registered $count group(s):"
  for (( j = 0; j < count; j++ )); do
    gname=$(jq -r ".[$j].group_name" <<<"$matches")
    gid=$(jq -r ".[$j].group_id" <<<"$matches")
    echo "     $gname ($gid)"
  done
done

echo
echo "Done: $matched_categories of $list_count categories matched existing groups on this site."
