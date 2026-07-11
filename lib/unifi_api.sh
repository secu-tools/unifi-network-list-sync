#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Thin wrappers around the UniFi Network "local" REST API (X-API-KEY auth).
# Every function takes a site's compact JSON object (as produced by
# lib/config.sh's get_site/list_sites) as its first argument, and pulls
# host / api_key / unifi_site / verify_cert out of it itself.
#
# "host" includes the scheme, e.g. "https://192.168.1.1". "unifi_site" is
# the site name segment used in the URL path (usually "default"), not the
# internal site UUID.
#
# "verify_cert" (see lib/validate.sh for the grammar) is false/absent (no
# verification - the default), true/"system" (normal CA verification), or
# one or more ';'-separated "sha256//<base64>" pins (curl --pinnedpubkey;
# recommended for a self-signed controller - see ./get_cert_pin.sh).
#
# Security notes:
#   - The API key is passed to curl via a private temp config file (-K),
#     never on the command line, so it can't be read out of the process
#     list by other local users while a request is in flight.
#   - Every value spliced into a URL path (site segment, group/device ids)
#     is validated against a strict pattern first, whether it came from
#     config or from an API response.

_UNIFI_API_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_UNIFI_API_LIB_DIR/shell_compat.sh"

# Matches a UniFi/MongoDB object id (used for group ids and device ids).
_unifi_is_object_id() {
  [[ "$1" =~ ^[0-9a-fA-F]{24}$ ]]
}

# Builds curl's base options into the _UNIFI_CURL_OPTS array for
# verify_cert's three modes. Plain global array, not a `local -n` nameref:
# namerefs need zsh 5.9+ (see lib/shell_compat.sh).
#
# -S alongside -s: response body stays silent, but curl's own TLS error
# text still reaches stderr, next to _unifi_report_tls_failure's [ERROR].
_unifi_curl_opts() {
  local verify_cert="$1"
  _UNIFI_CURL_OPTS=(-sS --connect-timeout 10 --max-time 60 --max-redirs 3)
  case "$verify_cert" in
    sha256//*)
      # --pinnedpubkey checks the pin independently of chain-of-trust, so
      # -k is still needed - a self-signed cert would otherwise fail
      # verification before curl gets to compare the pin.
      _UNIFI_CURL_OPTS+=(-k --pinnedpubkey "$verify_cert")
      ;;
    true|system)
      ;;
    *)
      _UNIFI_CURL_OPTS+=(-k)
      ;;
  esac
}

# _unifi_report_tls_failure <curl_exit_code> <host>
# Prints a specific [ERROR] for the two TLS failures verify_cert can
# cause, then returns 1. Returns 0 for success or any other exit code, so
# callers fall through to their own error handling otherwise.
_unifi_report_tls_failure() {
  local curl_rc="$1" host="$2"
  case "$curl_rc" in
    60)
      echo "[ERROR] TLS verification failed for $host: certificate not trusted." >&2
      return 1
      ;;
    90)
      echo "[ERROR] TLS pin mismatch for $host: certificate does not match verify_cert." >&2
      return 1
      ;;
    *)
      return 0
      ;;
  esac
}

# Writes the API key header into a private temp file (mktemp creates files
# mode 0600) and prints that file's path for use with curl's -K option.
# The caller must rm -f the file once the request finishes. api_key is
# validated at config load (no quotes/backslashes/control characters - see
# lib/validate.sh), so it cannot break out of the quoted config value.
_unifi_auth_file() {
  local api_key="$1" f
  f=$(mktemp) || return 1
  if ! printf 'header = "X-API-KEY: %s"\n' "$api_key" > "$f"; then
    rm -f "$f"
    return 1
  fi
  printf '%s\n' "$f"
}

# Reads host/api_key/unifi_site/verify_cert out of a site JSON object into
# the caller's local variables (named _host, _api_key, _site, _verify_cert).
_unifi_site_vars() {
  local site_json="$1"
  _host=$(jq -r '.host' <<<"$site_json")
  _api_key=$(jq -r '.api_key' <<<"$site_json")
  _site=$(jq -r '.unifi_site' <<<"$site_json")
  _verify_cert=$(jq -r '.verify_cert // false' <<<"$site_json")
}

# --- Certificate pin discovery (trust-on-first-use) --------------------
#
# The functions below fetch a controller's live certificate over the
# network via openssl (not curl) to discover a pin for a controller
# that isn't pinned yet. Used by _unifi_warn_if_cert_unverified and
# ./get_cert_pin.sh. This is TOFU, not a security check - every
# caller-facing message says so.

# _unifi_parse_hostport <host-url>
# Splits a "https://host[:port]" or "https://[ipv6]:[port]" URL (already
# validated by lib/validate.sh's host pattern) into hostname and port,
# printed on two lines. Defaults the port to 443 when absent.
_unifi_parse_hostport() {
  local url="$1" rest host port
  rest="${url#*://}"
  if [[ "$rest" == \[* ]]; then
    host="${rest#\[}"
    host="${host%%\]*}"
    rest="${rest#*\]}"
    port="${rest#:}"
    [[ "$rest" == "$port" ]] && port=""
  elif [[ "$rest" == *:* ]]; then
    host="${rest%%:*}"
    port="${rest##*:}"
  else
    host="$rest"
    port=""
  fi
  [[ -z "$port" ]] && port=443
  printf '%s\n%s\n' "$host" "$port"
}

# _unifi_run_with_timeout <seconds> <outfile> <command...>
# Runs a command with a hard wall-clock deadline, writing its stdout to
# outfile. Reimplements GNU coreutils' `timeout` (stock macOS lacks it)
# with plain job control. Always returns 0; callers judge success by
# whether outfile ended up with anything in it.
_unifi_run_with_timeout() {
  local secs="$1" outfile="$2"; shift 2
  ( "$@" < /dev/null > "$outfile" 2>/dev/null ) &
  local pid=$!
  ( sleep "$secs" 2>/dev/null; kill -TERM "$pid" 2>/dev/null ) &
  local watcher=$!
  # `|| true`: a signal-killed wait returning 128+signum is expected here,
  # not a real failure - but left unguarded it trips zsh's set -e inside
  # $(...) (unlike bash), aborting the caller instead of just this probe.
  wait "$pid" 2>/dev/null || true
  kill "$watcher" 2>/dev/null || true
  wait "$watcher" 2>/dev/null || true
  return 0
}

# unifi_fetch_cert_pin <host-url>
# Connects to host-url live and prints its certificate's current
# "sha256//<base64>" pin (curl --pinnedpubkey format). Prints nothing and
# returns 1 if openssl is missing, the connection fails, or it doesn't
# complete within 10 seconds. TOFU - not itself a security check.
unifi_fetch_cert_pin() {
  local host_url="$1"
  command -v openssl >/dev/null 2>&1 || return 1

  local host port target out pin
  { read -r host; read -r port; } < <(_unifi_parse_hostport "$host_url")
  [[ -z "$host" ]] && return 1
  if [[ "$host" == *:* ]]; then
    target="[$host]:$port"
  else
    target="$host:$port"
  fi

  local pubkey_pem
  out=$(mktemp) || return 1
  _unifi_run_with_timeout 10 "$out" \
    openssl s_client -connect "$target" -servername "$host"
  # Checked for emptiness on its own before going further: a failed
  # connection leaves "$out" empty, and piping that straight into
  # dgst/base64 would compute the hash of zero bytes and return it as if
  # it were a real pin, instead of failing.
  pubkey_pem=$(openssl x509 -pubkey -noout < "$out" 2>/dev/null) || true
  rm -f "$out"
  [[ -z "$pubkey_pem" ]] && return 1

  pin=$(printf '%s' "$pubkey_pem" \
        | openssl pkey -pubin -outform der 2>/dev/null \
        | openssl dgst -sha256 -binary 2>/dev/null \
        | openssl base64 -A 2>/dev/null) || true
  [[ -z "$pin" ]] && return 1
  printf 'sha256//%s\n' "$pin"
}

# _unifi_pin_matches_any <pin> <configured>: is pin one of configured's
# ';'-separated sha256// entries? Used by ./get_cert_pin.sh to flag when a
# freshly fetched pin differs from what's already configured for a site -
# manual split rather than `read -ra`, which bash and zsh spell
# differently (see lib/validate.sh).
_unifi_pin_matches_any() {
  local pin="$1" rest="$2" seg
  while [[ "$rest" == *";"* ]]; do
    seg="${rest%%;*}"
    rest="${rest#*;}"
    [[ "$seg" == "$pin" ]] && return 0
  done
  [[ "$rest" == "$pin" ]]
}

# unifi_fetch_cert_details <host-url>
# Like unifi_fetch_cert_pin, but for ./get_cert_pin.sh's fuller output:
# prints "subject=...", "issuer=...", "notAfter=...", "pin=sha256//..."
# on separate lines. Same failure modes as unifi_fetch_cert_pin.
unifi_fetch_cert_details() {
  local host_url="$1"
  command -v openssl >/dev/null 2>&1 || return 1

  local host port target out cert_pem pin subject issuer not_after
  { read -r host; read -r port; } < <(_unifi_parse_hostport "$host_url")
  [[ -z "$host" ]] && return 1
  if [[ "$host" == *:* ]]; then
    target="[$host]:$port"
  else
    target="$host:$port"
  fi

  out=$(mktemp) || return 1
  _unifi_run_with_timeout 10 "$out" \
    openssl s_client -connect "$target" -servername "$host"
  cert_pem=$(openssl x509 < "$out" 2>/dev/null) || true
  rm -f "$out"
  [[ -z "$cert_pem" ]] && return 1

  subject=$(openssl x509 -subject -noout <<<"$cert_pem" 2>/dev/null | sed 's/^subject=//') || true
  issuer=$(openssl x509 -issuer -noout <<<"$cert_pem" 2>/dev/null | sed 's/^issuer=//') || true
  not_after=$(openssl x509 -enddate -noout <<<"$cert_pem" 2>/dev/null | sed 's/^notAfter=//') || true
  pin=$(openssl x509 -pubkey -noout <<<"$cert_pem" 2>/dev/null \
        | openssl pkey -pubin -outform der 2>/dev/null \
        | openssl dgst -sha256 -binary 2>/dev/null \
        | openssl base64 -A 2>/dev/null) || true
  [[ -z "$pin" ]] && return 1

  printf 'subject=%s\n' "$subject"
  printf 'issuer=%s\n' "$issuer"
  printf 'notAfter=%s\n' "$not_after"
  printf 'pin=sha256//%s\n' "$pin"
}

# _unifi_warn_if_cert_unverified <verify_cert> <host>
# Prints a [WARN] when verify_cert leaves TLS verification off entirely
# (false/absent), including the controller's current pin if it can be
# fetched. Silent for true/"system"/a pin. Always returns 0 - advisory
# only, never a reason to fail the run.
_unifi_warn_if_cert_unverified() {
  local verify_cert="$1" host="$2" pin
  case "$verify_cert" in
    true|system|sha256//*) return 0 ;;
  esac
  echo "[WARN] TLS verification is OFF for $host." >&2
  pin=$(unifi_fetch_cert_pin "$host" 2>/dev/null) || true
  if [[ -n "$pin" ]]; then
    echo "[WARN] Current certificate pin for $host: $pin" >&2
    echo "[WARN] Verify out-of-band, then set verify_cert to it." >&2
  else
    echo "[WARN] Run ./get_cert_pin.sh $host to get its current pin." >&2
  fi
  return 0
}

# Looks up the internal site "name" segment (used in every /api/s/<this>/
# URL) for the site whose display name/desc matches display_name, via the
# controller's site list. Prints the segment (e.g. "default") on success;
# prints nothing and returns 1 if no site matches or the site can't be
# resolved.
unifi_resolve_site_segment() {
  local host="$1" api_key="$2" verify_cert="$3" display_name="$4"
  local resp segment auth curl_rc
  _unifi_curl_opts "$verify_cert"
  auth=$(_unifi_auth_file "$api_key") || return 1
  resp=$(curl "${_UNIFI_CURL_OPTS[@]}" -K "$auth" \
    -X GET "$host/proxy/network/api/self/sites" \
    -H "Accept: application/json")
  curl_rc=$?
  rm -f "$auth"
  _unifi_report_tls_failure "$curl_rc" "$host" && : || return 1
  segment=$(jq -r --arg name "$display_name" \
    '[.data[] | select(.desc == $name or .name == $name)][0].name // empty' <<<"$resp" 2>/dev/null)
  if [[ -z "$segment" ]]; then
    echo "[ERROR] Could not resolve a UniFi site matching \"$display_name\" via $host/proxy/network/api/self/sites: ${resp:0:300}" >&2
    return 1
  fi
  if ! [[ "$segment" =~ ^[A-Za-z0-9_-]+$ ]]; then
    echo "[ERROR] Controller returned an unexpected site identifier for \"$display_name\"; refusing to use it." >&2
    return 1
  fi
  echo "$segment"
}

unifi_list_devices() {
  local site_json="$1"
  local _host _api_key _site _verify_cert auth rc
  _unifi_site_vars "$site_json"
  _unifi_curl_opts "$_verify_cert"
  auth=$(_unifi_auth_file "$_api_key") || return 1
  curl "${_UNIFI_CURL_OPTS[@]}" -K "$auth" \
    -X GET "$_host/proxy/network/api/s/$_site/stat/device" \
    -H "Accept: application/json"
  rc=$?
  rm -f "$auth"
  _unifi_report_tls_failure "$rc" "$_host"
  return "$rc"
}

unifi_set_device_disabled() {
  local site_json="$1" device_id="$2" disabled="$3"
  local _host _api_key _site _verify_cert auth rc
  if ! _unifi_is_object_id "$device_id"; then
    echo "[ERROR] '$device_id' is not a valid UniFi device id (expected 24 hex characters)" >&2
    return 1
  fi
  if [[ "$disabled" != "true" && "$disabled" != "false" ]]; then
    echo "[ERROR] disabled must be 'true' or 'false', got: $disabled" >&2
    return 1
  fi
  _unifi_site_vars "$site_json"
  _unifi_curl_opts "$_verify_cert"
  auth=$(_unifi_auth_file "$_api_key") || return 1
  curl "${_UNIFI_CURL_OPTS[@]}" -K "$auth" \
    -X PUT "$_host/proxy/network/api/s/$_site/rest/device/$device_id" \
    -H "Accept: application/json" \
    -d "{\"disabled\": $disabled}"
  rc=$?
  rm -f "$auth"
  _unifi_report_tls_failure "$rc" "$_host"
  return "$rc"
}

unifi_list_firewall_groups() {
  local site_json="$1"
  local _host _api_key _site _verify_cert auth rc
  _unifi_site_vars "$site_json"
  _unifi_curl_opts "$_verify_cert"
  auth=$(_unifi_auth_file "$_api_key") || return 1
  curl "${_UNIFI_CURL_OPTS[@]}" -K "$auth" \
    -X GET "$_host/proxy/network/api/s/$_site/rest/firewallgroup" \
    -H "Accept: application/json"
  rc=$?
  rm -f "$auth"
  _unifi_report_tls_failure "$rc" "$_host"
  return "$rc"
}

# Creates a new (empty) firewall group and prints its new group_id.
# Prints nothing and returns 1 on failure. UniFi does not allow two
# firewall groups on the same site to share a name; if creation fails for
# that reason, prints a specific, actionable message instead of the raw
# API error. The returned id is validated before use - a response that
# doesn't carry a well-formed id is treated as a failure, never persisted.
unifi_create_firewall_group() {
  local site_json="$1" name="$2" group_type="$3"
  local _host _api_key _site _verify_cert resp gid msg auth curl_rc
  _unifi_site_vars "$site_json"
  _unifi_curl_opts "$_verify_cert"
  auth=$(_unifi_auth_file "$_api_key") || return 1
  resp=$(jq -n --arg name "$name" --arg type "$group_type" \
           '{name: $name, group_type: $type, group_members: []}' \
         | curl "${_UNIFI_CURL_OPTS[@]}" -K "$auth" \
             -X POST "$_host/proxy/network/api/s/$_site/rest/firewallgroup" \
             -H "Content-Type: application/json" -H "Accept: application/json" \
             -d @-)
  curl_rc=$?
  rm -f "$auth"
  _unifi_report_tls_failure "$curl_rc" "$_host" && : || return 1
  gid=$(jq -r '.data[0]._id // empty' <<<"$resp" 2>/dev/null)
  if [[ -z "$gid" ]]; then
    msg=$(jq -r '.meta.msg // empty' <<<"$resp" 2>/dev/null)
    # tr rather than bash's ${msg,,}: that expansion does not exist in zsh.
    local msg_lc
    msg_lc=$(printf '%s' "$msg" | tr '[:upper:]' '[:lower:]')
    if [[ "$msg_lc" == *"exist"* || "$msg_lc" == *"duplicate"* || "$msg_lc" == *"taken"* ]]; then
      echo "[ERROR] Could not create firewall group '$name': a group with this name already exists on the UniFi controller ($msg)" >&2
    else
      echo "[ERROR] Failed to create firewall group '$name': ${resp:0:300}" >&2
    fi
    return 1
  fi
  if ! _unifi_is_object_id "$gid"; then
    echo "[ERROR] Controller returned an unexpected id for new firewall group '$name'; refusing to use it: ${resp:0:300}" >&2
    return 1
  fi
  echo "$gid"
}

# Replaces a firewall group's name/type/members. members_file has one
# member (IP or CIDR) per line; pass /dev/null to clear a group.
unifi_replace_firewall_group() {
  local site_json="$1" group_id="$2" name="$3" group_type="$4" members_file="$5"
  local _host _api_key _site _verify_cert resp rc auth curl_rc
  if ! _unifi_is_object_id "$group_id"; then
    echo "[ERROR] '$group_id' is not a valid UniFi group id (expected 24 hex characters); refusing to update '$name'" >&2
    return 1
  fi
  _unifi_site_vars "$site_json"
  _unifi_curl_opts "$_verify_cert"
  auth=$(_unifi_auth_file "$_api_key") || return 1
  resp=$(jq -Rn --arg name "$name" --arg type "$group_type" \
           '{name: $name, group_type: $type, group_members: [inputs]}' "$members_file" \
         | curl "${_UNIFI_CURL_OPTS[@]}" -K "$auth" \
             -X PUT "$_host/proxy/network/api/s/$_site/rest/firewallgroup/$group_id" \
             -H "Content-Type: application/json" -H "Accept: application/json" \
             -d @-)
  curl_rc=$?
  rm -f "$auth"
  _unifi_report_tls_failure "$curl_rc" "$_host" && : || return 1
  rc=$(jq -r '.meta.rc // "unknown"' <<<"$resp" 2>/dev/null)
  if [[ "$rc" != "ok" ]]; then
    echo "[ERROR] Update failed for '$name': ${resp:0:300}" >&2
    return 1
  fi
}
