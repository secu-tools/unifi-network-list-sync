#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Connects to a UniFi controller and prints the sha256// pin of the
# certificate it presents right now, in the exact format expected by a
# site's "verify_cert" field (see README - Certificate verification).
#
# Usage:
#   ./get_cert_pin.sh <https://host[:port]>
#   ./get_cert_pin.sh <site_name>
#
#   A https://... argument is queried directly, no config file needed -
#   this is what you want the first time, before the site is even set up.
#   Anything else is looked up as a "name" from config/sites/*.json, so
#   you can re-check an already-configured site's current pin (e.g. ahead
#   of a controller's certificate expiring or being replaced) without
#   re-typing its host.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$SCRIPT_DIR/lib/shell_compat.sh"
source "$SCRIPT_DIR/lib/deps.sh"
source "$SCRIPT_DIR/lib/permissions.sh"
source "$SCRIPT_DIR/lib/config.sh"
source "$SCRIPT_DIR/lib/unifi_api.sh"

check_dependencies
check_permissions "$SCRIPT_DIR"

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <https://host[:port]>" >&2
  echo "       $0 <site_name>" >&2
  exit 1
fi
ARG="$1"

if ! command -v openssl >/dev/null 2>&1; then
  echo "[ERROR] openssl is required for this script but was not found on PATH." >&2
  exit 1
fi

CONFIGURED_VERIFY_CERT=""
if [[ "$ARG" =~ ^https?:// ]]; then
  HOST_URL="$ARG"
else
  SITES_DIR="$SCRIPT_DIR/config/sites"
  config_require_sites_dir "$SITES_DIR"
  site=$(get_site "$SITES_DIR" "$ARG")
  if [[ -z "$site" ]]; then
    echo "[ERROR] No site named \"$ARG\" found in $SITES_DIR (and it's not a https:// URL)." >&2
    exit 1
  fi
  HOST_URL=$(jq -r '.host' <<<"$site")
  CONFIGURED_VERIFY_CERT=$(jq -r '.verify_cert // empty' <<<"$site")
fi

echo "Connecting to $HOST_URL ..." >&2
details=$(unifi_fetch_cert_details "$HOST_URL")
if [[ -z "$details" ]]; then
  echo "[ERROR] Could not fetch a certificate from $HOST_URL." >&2
  exit 1
fi

# sed rather than a `while IFS='=' read` loop: a value ending in "="
# (guaranteed for "pin=sha256//...=", base64 padding) is indistinguishable
# from a trailing empty field once IFS='=' has split it apart - some
# `read` builds silently drop it instead of folding it back into the last
# variable, quietly truncating exactly the value this script exists to
# print correctly.
subject=$(echo "$details" | sed -n 's/^subject=//p')
issuer=$(echo "$details" | sed -n 's/^issuer=//p')
not_after=$(echo "$details" | sed -n 's/^notAfter=//p')
pin=$(echo "$details" | sed -n 's/^pin=//p')

echo "  Subject:   $subject"
echo "  Issuer:    $issuer"
echo "  Expires:   $not_after"
echo "  Pin:       $pin"
echo

if [[ "$CONFIGURED_VERIFY_CERT" == sha256//* ]]; then
  if _unifi_pin_matches_any "$pin" "$CONFIGURED_VERIFY_CERT"; then
    echo "Matches the pin already configured for this site."
  else
    echo "[WARN] Does NOT match the pin already configured for this site:"
    echo "[WARN]   configured: $CONFIGURED_VERIFY_CERT"
    echo "[WARN]   live now:   $pin"
    echo "[WARN] Confirm out-of-band before updating config - this may mean interception."
  fi
  echo
fi

echo "Verify out-of-band before trusting this pin. Once confirmed, set this site's verify_cert to:"
echo "  \"$pin\""
