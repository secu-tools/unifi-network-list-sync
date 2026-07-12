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
# "verify_cert" (see lib/validate.sh for the grammar) is true/"system"/
# absent (normal CA verification - the default), false (no verification;
# only allowed when host is http://, checked at config-validation time),
# or one or more ';'-separated "sha256//<base64>" pins (curl
# --pinnedpubkey; recommended for a self-signed controller - see
# ./get_cert_pin.sh).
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
  local verify_cert="$1" extra
  _UNIFI_CURL_OPTS=(-sS --connect-timeout 10 --max-time 60 --max-redirs 3)
  while IFS= read -r extra; do
    _UNIFI_CURL_OPTS+=("$extra")
  done < <(_verify_cert_curl_opts "$verify_cert")
}

# _verify_cert_curl_opts <verify_cert>
# Prints the curl flags implementing verify_cert's three modes, one per
# line: true/"system" -> nothing (normal verification); one or more
# "sha256//" pins -> "-k" plus "--pinnedpubkey <pins>" (--pinnedpubkey
# checks independently of chain-of-trust, so -k is still needed for a
# self-signed cert to get that far); anything else (false/absent) -> "-k"
# alone. Shared by _unifi_curl_opts (UniFi API calls) and
# lib/list_sync.sh's fetch functions (list downloads) - same grammar,
# different base curl flags around it.
_verify_cert_curl_opts() {
  local verify_cert="$1"
  case "$verify_cert" in
    sha256//*)
      printf -- '-k\n--pinnedpubkey\n%s\n' "$verify_cert"
      ;;
    true|system)
      ;;
    *)
      printf -- '-k\n'
      ;;
  esac
}

# _verify_cert_is_off <verify_cert>
# True if verify_cert leaves TLS verification off entirely (false or
# absent) - neither true/"system" nor a sha256// pin. Shared by
# _unifi_warn_if_cert_unverified (site/API calls) and lib/list_sync.sh's
# fetch warning (list downloads).
_verify_cert_is_off() {
  case "$1" in
    true|system|sha256//*) return 1 ;;
    *) return 0 ;;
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
  # Not ".verify_cert // true": jq's "//" falls through to the right-hand
  # side for a JSON `false` too, same as null/missing - that would
  # silently turn an explicit "verify_cert": false back into "true" here.
  _verify_cert=$(jq -r 'if has("verify_cert") then .verify_cert else true end' <<<"$site_json")
}

# --- Certificate pin discovery (trust-on-first-use) --------------------
#
# The functions below fetch a controller's live certificate over the
# network via openssl (not curl) to discover a pin for a controller
# that isn't pinned yet. Used by _unifi_warn_if_cert_unverified and
# ./get_cert_pin.sh. This is TOFU, not a security check - every
# caller-facing message says so.

# _unifi_parse_hostport <host-url>
# Splits a "https://host[:port]" or "https://[ipv6]:[port]" URL into
# hostname and port, printed on two lines. Defaults the port to 443 when
# absent. Strips any trailing path/query first - the host is usually
# already bare (validated by lib/validate.sh's host pattern), but
# unifi_resolve_final_url's output (curl's %{url_effective}) always
# includes at least a trailing "/".
_unifi_parse_hostport() {
  local url="$1" rest host port
  rest="${url#*://}"
  rest="${rest%%[/?]*}"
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
# by polling rather than a second "watcher" background job racing a
# `wait` on the first: that shape (two outstanding background jobs, one
# `wait`ing on the other while a second is also live) hits a real bash
# bug where a fast-finishing job's completion is missed and `wait` blocks
# for the full deadline anyway - reliably, whenever this function's own
# caller is itself running inside a $(...) subshell (exactly how every
# caller here does use it). A single background job, polled with `kill
# -0` instead of `wait`ing on it directly, sidesteps that entirely.
# Always returns 0; callers judge success by whether outfile ended up
# with anything in it.
_unifi_run_with_timeout() {
  local secs="$1" outfile="$2"; shift 2
  ( "$@" < /dev/null > "$outfile" 2>/dev/null ) &
  local pid=$! elapsed_ms=0 poll_ms=100 timeout_ms=$(( secs * 1000 ))
  while kill -0 "$pid" 2>/dev/null; do
    if (( elapsed_ms >= timeout_ms )); then
      kill -TERM "$pid" 2>/dev/null || true
      break
    fi
    sleep 0.1
    elapsed_ms=$(( elapsed_ms + poll_ms ))
  done
  # `|| true`: a signal-killed wait returning 128+signum is expected here,
  # not a real failure - but left unguarded it trips zsh's set -e inside
  # $(...) (unlike bash), aborting the caller instead of just this probe.
  wait "$pid" 2>/dev/null || true
  return 0
}

# _unifi_fetch_live_cert_transcript <host-url> <out-file>
# Connects to host-url live and writes openssl s_client's raw transcript
# to out-file (the caller's to clean up) - the shared primitive behind
# _unifi_fetch_live_cert_pem and unifi_fetch_cert_details below, so
# neither has to duplicate the connect logic. Returns 1 if openssl is
# missing or host-url can't be parsed; a failed/timed-out connection is
# not itself a failure here - it just leaves out-file empty, same as
# _unifi_run_with_timeout's own contract.
_unifi_fetch_live_cert_transcript() {
  local host_url="$1" out_file="$2" host port target
  command -v openssl >/dev/null 2>&1 || return 1
  { read -r host; read -r port; } < <(_unifi_parse_hostport "$host_url")
  [[ -z "$host" ]] && return 1
  if [[ "$host" == *:* ]]; then
    target="[$host]:$port"
  else
    target="$host:$port"
  fi
  _unifi_run_with_timeout 10 "$out_file" \
    openssl s_client -connect "$target" -servername "$host"
  return 0
}

# _unifi_fetch_live_cert_pem <host-url>
# Connects to host-url live and prints the PEM certificate it presents
# right now. Prints nothing and returns 1 if openssl is missing, the
# connection fails, or it doesn't complete within 10 seconds. Shared by
# unifi_fetch_cert_pin and _unifi_check_pin_cert_validity below.
# (unifi_fetch_cert_details, further down, needs both the cert and the
# connection's "Verify return code" - it calls
# _unifi_fetch_live_cert_transcript directly instead, so both come from
# one connection rather than two.)
_unifi_fetch_live_cert_pem() {
  local host_url="$1" out cert_pem
  out=$(mktemp) || return 1
  _unifi_fetch_live_cert_transcript "$host_url" "$out" || { rm -f "$out"; return 1; }
  cert_pem=$(openssl x509 < "$out" 2>/dev/null) || true
  rm -f "$out"
  [[ -z "$cert_pem" ]] && return 1
  printf '%s\n' "$cert_pem"
}

# unifi_fetch_cert_pin <host-url>
# Prints host-url's current certificate as a "sha256//<base64>" pin
# (curl --pinnedpubkey format). Same failure modes as
# _unifi_fetch_live_cert_pem. TOFU - not itself a security check.
unifi_fetch_cert_pin() {
  local host_url="$1" cert_pem pin
  cert_pem=$(_unifi_fetch_live_cert_pem "$host_url") || return 1

  pin=$(openssl x509 -pubkey -noout <<<"$cert_pem" 2>/dev/null \
        | openssl pkey -pubin -outform der 2>/dev/null \
        | openssl dgst -sha256 -binary 2>/dev/null \
        | openssl base64 -A 2>/dev/null) || true
  [[ -z "$pin" ]] && return 1
  printf 'sha256//%s\n' "$pin"
}

# _unifi_cert_pem_is_valid_now <cert-pem>
# True if cert-pem is currently within its validity window (not expired,
# not yet valid) - checked via openssl's own X.509 date validation
# (openssl verify), not curl's: curl's own date checks are disabled by -k
# in pin mode (see _unifi_curl_opts), so without this, an expired-but-
# correctly-pinned certificate would be accepted forever.
_unifi_cert_pem_is_valid_now() {
  local cert_pem="$1" cert_file rc
  cert_file=$(mktemp) || return 1
  printf '%s\n' "$cert_pem" > "$cert_file"
  openssl verify -CAfile "$cert_file" -partial_chain "$cert_file" >/dev/null 2>&1
  rc=$?
  rm -f "$cert_file"
  return "$rc"
}

# _unifi_check_pin_cert_validity <host>
# For pin-mode verify_cert: confirms the certificate host presents right
# now is currently valid (see _unifi_cert_pem_is_valid_now). Pin mode's
# security guarantee depends on this, so unlike the best-effort pin
# lookups above, a missing openssl is a hard failure here, not a silent
# skip. Prints [ERROR] and returns 1 on any failure; returns 0 (silent)
# only when the live certificate is currently valid.
_unifi_check_pin_cert_validity() {
  local host="$1" cert_pem
  if ! command -v openssl >/dev/null 2>&1; then
    echo "[ERROR] openssl is required to verify certificate dates for $host in pin mode." >&2
    return 1
  fi
  cert_pem=$(_unifi_fetch_live_cert_pem "$host") || {
    echo "[ERROR] Could not fetch a certificate from $host to check its validity dates." >&2
    return 1
  }
  if ! _unifi_cert_pem_is_valid_now "$cert_pem"; then
    echo "[ERROR] Certificate presented by $host is not currently valid (expired or not yet valid)." >&2
    return 1
  fi
  return 0
}

# unifi_resolve_final_url <url>
# Follows redirects (curl -L) and prints the number of redirects followed
# and the final URL landed on, on two lines. Used by ./get_cert_pin.sh so
# a http:// argument that a server upgrades to https:// via a real
# redirect still gets pinned at the right place - curl does not preload
# HSTS, so this only catches an actual redirect response, not a
# browser-style implicit upgrade. Prints nothing and returns 1 if the
# request could not be completed at all.
unifi_resolve_final_url() {
  local url="$1" out
  out=$(curl -sL -k -o /dev/null -w '%{num_redirects}\n%{url_effective}' \
    --connect-timeout 10 --max-time 20 --max-redirs 5 "$url" 2>/dev/null) || return 1
  [[ -z "$out" ]] && return 1
  printf '%s\n' "$out"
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
# prints "subject=...", "issuer=...", "notAfter=...", "pin=sha256//...",
# "valid=true"/"valid=false" (see _unifi_cert_pem_is_valid_now),
# "trusted=true"/"trusted=false" (from the same connection's own "Verify
# return code" - openssl's default verification against the system's CA
# store, independent of curl's) on separate lines. One connection total -
# calling _unifi_fetch_live_cert_transcript directly, rather than through
# _unifi_fetch_live_cert_pem plus a second connection to also check trust,
# matters here: a slow-to-answer controller makes that difference very
# noticeable. Same failure modes as _unifi_fetch_live_cert_pem.
unifi_fetch_cert_details() {
  local host_url="$1" out cert_pem pin subject issuer not_after valid trusted
  out=$(mktemp) || return 1
  _unifi_fetch_live_cert_transcript "$host_url" "$out" || { rm -f "$out"; return 1; }
  cert_pem=$(openssl x509 < "$out" 2>/dev/null) || true
  trusted=false
  grep -q "Verify return code: 0" "$out" 2>/dev/null && trusted=true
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

  valid=false
  _unifi_cert_pem_is_valid_now "$cert_pem" && valid=true

  printf 'subject=%s\n' "$subject"
  printf 'issuer=%s\n' "$issuer"
  printf 'notAfter=%s\n' "$not_after"
  printf 'pin=sha256//%s\n' "$pin"
  printf 'valid=%s\n' "$valid"
  printf 'trusted=%s\n' "$trusted"
}

# _unifi_warn_if_cert_unverified <verify_cert> <host>
# Prints a [WARN] when verify_cert leaves TLS verification off entirely
# (false/absent), including the controller's current pin if it can be
# fetched. Silent for true/"system"/a pin. Always returns 0 - advisory
# only, never a reason to fail the run.
_unifi_warn_if_cert_unverified() {
  local verify_cert="$1" host="$2" pin
  _verify_cert_is_off "$verify_cert" || return 0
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
