#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Thin wrappers around the UniFi Network "local" REST API (X-API-KEY auth).
# Every function takes a site's compact JSON object (as produced by
# lib/config.sh's get_site/list_sites) as its first argument, and pulls
# host / api_key / unifi_site / verify_cert out of it itself.
#
# "host" includes the scheme, e.g. "https://10.150.233.1". "unifi_site" is
# the site name segment used in the URL path (usually "default"), not the
# internal site UUID. "verify_cert" (true/false) controls whether curl
# validates the controller's TLS certificate; most local controllers use a
# self-signed cert, so this defaults to false (skip verification) when unset.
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

# Builds curl's base options into the _UNIFI_CURL_OPTS array, honoring
# verify_cert. A plain global array rather than a `local -n` nameref:
# namerefs only arrived in zsh 5.9, and this project also runs under zsh
# (see lib/shell_compat.sh).
_unifi_curl_opts() {
  local verify_cert="$1"
  _UNIFI_CURL_OPTS=(-s --connect-timeout 10 --max-time 60 --max-redirs 3)
  [[ "$verify_cert" == "true" ]] || _UNIFI_CURL_OPTS+=(-k)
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

# Looks up the internal site "name" segment (used in every /api/s/<this>/
# URL) for the site whose display name/desc matches display_name, via the
# controller's site list. Prints the segment (e.g. "default") on success;
# prints nothing and returns 1 if no site matches or the site can't be
# resolved.
unifi_resolve_site_segment() {
  local host="$1" api_key="$2" verify_cert="$3" display_name="$4"
  local resp segment auth
  _unifi_curl_opts "$verify_cert"
  auth=$(_unifi_auth_file "$api_key") || return 1
  resp=$(curl "${_UNIFI_CURL_OPTS[@]}" -K "$auth" \
    -X GET "$host/proxy/network/api/self/sites" \
    -H "Accept: application/json")
  rm -f "$auth"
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
    -X PUT "$_host/proxy/network/api/s/$_site/stat/device" \
    -H "Accept: application/json"
  rc=$?
  rm -f "$auth"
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
  local _host _api_key _site _verify_cert resp gid msg auth
  _unifi_site_vars "$site_json"
  _unifi_curl_opts "$_verify_cert"
  auth=$(_unifi_auth_file "$_api_key") || return 1
  resp=$(jq -n --arg name "$name" --arg type "$group_type" \
           '{name: $name, group_type: $type, group_members: []}' \
         | curl "${_UNIFI_CURL_OPTS[@]}" -K "$auth" \
             -X POST "$_host/proxy/network/api/s/$_site/rest/firewallgroup" \
             -H "Content-Type: application/json" -H "Accept: application/json" \
             -d @-)
  rm -f "$auth"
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
  local _host _api_key _site _verify_cert resp rc auth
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
  rm -f "$auth"
  rc=$(jq -r '.meta.rc // "unknown"' <<<"$resp" 2>/dev/null)
  if [[ "$rc" != "ok" ]]; then
    echo "[ERROR] Update failed for '$name': ${resp:0:300}" >&2
    return 1
  fi
}
