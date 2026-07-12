#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Enables or disables a single UniFi device on a chosen site.
#
# Usage: ./set_device_disabled.sh <site_name> <device_id> <true|false>
#   site_name:  "name" of a site from config/sites/*.json (e.g. "Main Site")
#   device_id:  UniFi device _id to enable/disable
#   true|false: true to disable the device, false to enable it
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

if [[ $# -ne 3 ]]; then
  echo "Usage: $0 <site_name> <device_id> <true|false>" >&2
  exit 1
fi

SITE_NAME="$1"
DEVICE_ID="$2"
DISABLED="$3"

if [[ "$DISABLED" != "true" && "$DISABLED" != "false" ]]; then
  echo "The disabled argument must be 'true' or 'false'" >&2
  exit 1
fi

# Device ids are UniFi/MongoDB object ids; validating here keeps arbitrary
# text out of the API URL path.
if ! [[ "$DEVICE_ID" =~ ^[0-9a-fA-F]{24}$ ]]; then
  echo "The device_id argument must be a 24-character hex UniFi device id" >&2
  exit 1
fi

site=$(get_site "$SITES_DIR" "$SITE_NAME")
if [[ -z "$site" ]]; then
  echo "[ERROR] No site named \"$SITE_NAME\" found in $SITES_DIR" >&2
  exit 1
fi
site=$(resolve_site "$site") || exit 1

unifi_set_device_disabled "$site" "$DEVICE_ID" "$DISABLED"
