#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Connects to a UniFi controller and prints the sha256// pin of the
# certificate it presents right now, in the exact format expected by a
# site's "verify_cert" field (see README - Certificate verification).
#
# Usage:
#   ./get_cert_pin.sh <http(s)://host[:port]>
#   ./get_cert_pin.sh <site_name>
#
#   A URL argument is followed for redirects (like a browser would) and
#   pinned at wherever it actually lands - a http:// URL that never
#   redirects to https:// is refused, since there is no TLS to pin.
#   Anything else is looked up as a "name" from config/sites/*.json. A
#   site configured with a plain http:// host is not probed at all - its
#   verify_cert already does nothing either way, so this just says so
#   instead of trying to fetch a certificate that was never there.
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

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <http(s)://host[:port]>" >&2
  echo "       $0 <site_name>" >&2
  exit 1
fi
ARG="$1"

if ! command -v openssl >/dev/null 2>&1; then
  echo "[ERROR] openssl is required for this script but was not found on PATH." >&2
  exit 1
fi

CONFIGURED_VERIFY_CERT=""
REDIRECTED=0
if [[ "$ARG" =~ ^https?:// ]]; then
  echo "Connecting to $ARG ..." >&2
  resolved=$(unifi_resolve_final_url "$ARG") || {
    echo "[ERROR] Could not reach $ARG." >&2
    exit 1
  }
  num_redirects=$(sed -n '1p' <<<"$resolved")
  final_url=$(sed -n '2p' <<<"$resolved")
  if [[ "$final_url" != https://* ]]; then
    echo "[ERROR] $final_url does not use TLS - nothing to pin." >&2
    exit 1
  fi
  HOST_URL="$final_url"
  [[ "$num_redirects" != "0" ]] && REDIRECTED=1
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

  if [[ "$HOST_URL" != https://* ]]; then
    echo "[WARN] TLS verification is OFF for $HOST_URL."
    echo "[WARN] Consider https and a certificate pin."
    exit 0
  fi
  echo "Connecting to $HOST_URL ..." >&2
fi

if [[ "$REDIRECTED" == "1" ]]; then
  echo "  Final URL: $HOST_URL (Redirected)"
else
  echo "  Final URL: $HOST_URL"
fi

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
valid=$(echo "$details" | sed -n 's/^valid=//p')
trusted=$(echo "$details" | sed -n 's/^trusted=//p')

echo "  Subject: $subject"
echo "  Issuer: $issuer"
echo "  Expires: $not_after"
echo "  Pin: $pin"
if [[ "$trusted" == "true" ]]; then
  echo "  Trusted by system: yes"
else
  echo "  Trusted by system: no"
fi
[[ "$valid" == "false" ]] && echo "[WARN] Certificate is not currently valid (expired or not yet valid)."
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
