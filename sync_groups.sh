#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Registers already-existing UniFi firewall groups into a site's config
# file, so sync_lists.sh reuses groups created by hand (or by another
# tool) instead of creating duplicates. For each category in
# config/lists.json, scans the site's live firewall groups for names
# matching that category's name_template and group_type (see
# lib/group_sync.sh for the numbering/stopping rule); a category with no
# match is left untouched.
#
# Usage: ./sync_groups.sh <site_name>
#   site_name: "name" of a site from config/sites/*.json. Required - only
#              ever touches the one site you name.
#
# Safe to re-run any time: only overwrites a category's group registry
# with what is live on the controller; never creates, renames, or
# deletes a firewall group itself.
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
source "$SCRIPT_DIR/lib/lock.sh"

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

# Same lock as sync_lists.sh: both rewrite the site's group registry.
LOCK_DIR="$SCRIPT_DIR/.sync_lists.lock"
if ! acquire_lock "$LOCK_DIR"; then
  echo "[ERROR] A sync run appears to be in progress (lock: $LOCK_DIR). Try again when it has finished." >&2
  exit 1
fi
trap 'release_lock "$LOCK_DIR"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

site=$(get_site "$SITES_DIR" "$SITE_NAME")
if [[ -z "$site" ]]; then
  echo "[ERROR] No site named \"$SITE_NAME\" found in $SITES_DIR" >&2
  exit 1
fi
site=$(resolve_site "$site") || exit 1

remote_groups_resp=$(unifi_list_firewall_groups "$site")
# meta.rc too, not just .data: an error reply carries an empty data array,
# which would read as "no group matched".
remote_groups_data=$(jq -c 'if .meta.rc == "ok" then .data // empty else empty end' <<<"$remote_groups_resp" 2>/dev/null)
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

  if ! set_category_groups "$site" "$category" "$matches"; then
    echo "[ERROR] Could not save '$category' groups to the site config file." >&2
    exit 1
  fi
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
