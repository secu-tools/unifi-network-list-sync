#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Prints all firewall groups currently defined on a site (pretty-printed).
#
# Usage: ./get_firewall_groups.sh <site_name>
#   site_name: "name" of a site from config/sites/*.json (e.g. "Main Site").
#              Required - every site is different, so this never silently
#              picks one for you.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$SCRIPT_DIR/lib/shell_compat.sh"
source "$SCRIPT_DIR/lib/deps.sh"
source "$SCRIPT_DIR/lib/permissions.sh"
source "$SCRIPT_DIR/lib/git_verify.sh"
source "$SCRIPT_DIR/lib/config.sh"
source "$SCRIPT_DIR/lib/unifi_api.sh"

check_dependencies
check_permissions "$SCRIPT_DIR"
check_git_integrity "$SCRIPT_DIR"

SITES_DIR="$SCRIPT_DIR/config/sites"
config_require_sites_dir "$SITES_DIR"

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <site_name>" >&2
  exit 1
fi
SITE_NAME="$1"
site=$(get_site "$SITES_DIR" "$SITE_NAME")
if [[ -z "$site" ]]; then
  echo "[ERROR] No site named \"$SITE_NAME\" found in $SITES_DIR" >&2
  exit 1
fi
site=$(resolve_site "$site") || exit 1

unifi_list_firewall_groups "$site" | jq .
