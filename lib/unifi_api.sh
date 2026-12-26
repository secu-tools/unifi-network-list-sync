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
# absent (normal CA verification - the default), false (no verification:
# required when host is http://, accepted but insecure with https://),
# or one or more ';'-separated "sha256//<base64>" pins (curl
# --pinnedpubkey; recommended for a self-signed controller - see
# ./get_cert_pin.sh).
#
# Security notes:
#   - The API key is passed to curl as a config file (-K) read from a
#     pipe: never on the command line, where other local users could read
#     it from the process list, and never on disk, where an interrupted
#     run would leave it behind.
#   - Every value spliced into a URL path (site segment, group/device ids)
#     is validated against a strict pattern first, whether it came from
#     config or from an API response.
#   - Every TLS connection requires TLS 1.2 or newer (--tlsv1.2).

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
  _UNIFI_CURL_OPTS=(-sS --tlsv1.2 --connect-timeout 10 --max-time 60 --max-redirs 3)
  while IFS= read -r extra; do
    _UNIFI_CURL_OPTS+=("$extra")
  done < <(_verify_cert_curl_opts "$verify_cert")
}

# _verify_cert_curl_opts <verify_cert>
# Prints the curl flags for verify_cert's three modes, one per line:
# true/"system" -> nothing; sha256// pins -> "-k --pinnedpubkey <pins>"
# (--pinnedpubkey verifies independently of chain-of-trust; -k lets a
# self-signed cert get that far); anything else -> "-k" alone. Shared
# with lib/list_sync.sh's fetch functions.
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

# _unifi_request <host> <api_key> <verify_cert> <method> <api_path> [curl args...]
# One API call: prints the response body and returns curl's exit status,
# after an [ERROR] for the TLS failures verify_cert can cause. A request
# body is read from stdin when the caller passes "-d @-". api_key is
# validated at config load (no quotes/backslashes/control characters - see
# lib/validate.sh), so it cannot break out of the quoted config value.
_unifi_request() {
  local host="$1" api_key="$2" verify_cert="$3" method="$4" api_path="$5" rc=0
  shift 5
  _unifi_curl_opts "$verify_cert"
  curl "${_UNIFI_CURL_OPTS[@]}" -K <(printf 'header = "X-API-KEY: %s"\n' "$api_key") \
    -X "$method" "$host/proxy/network$api_path" -H "Accept: application/json" "$@" || rc=$?
  _unifi_report_tls_failure "$rc" "$host" || true
  return "$rc"
}

# _unifi_site_request <site_json> <method> <site_path> [curl args...]
# _unifi_request for a path below the site's own /api/s/<site>.
_unifi_site_request() {
  local site_json="$1" method="$2" site_path="$3"
  local _host _api_key _site _verify_cert
  shift 3
  _unifi_site_vars "$site_json"
  _unifi_request "$_host" "$_api_key" "$_verify_cert" "$method" "/api/s/$_site$site_path" "$@"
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
  # An explicit null means "not set", so it must verify like a missing one.
  _verify_cert=$(jq -r 'if .verify_cert == null then true else .verify_cert end' <<<"$site_json")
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
# hostname and port, printed on two lines; port defaults to 443. Strips
# any trailing path/query (unifi_resolve_final_url's output always has
# at least a trailing "/").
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
# Runs a command with a wall-clock deadline, writing its stdout to
# outfile (stock macOS has no `timeout` binary). MUST stay a single
# background job polled with `kill -0`: a second "watcher" job racing a
# `wait` hits a bash bug that blocks for the full deadline when the
# caller runs inside $(...) - as every caller here does. Always returns
# 0; callers judge success by whether outfile has content.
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
# Connects live and writes openssl s_client's raw transcript to out-file
# (the caller's to clean up). Returns 1 if openssl is missing or
# host-url can't be parsed; a failed/timed-out connection just leaves
# out-file empty.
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
# Connects live and prints the PEM certificate presented right now.
# Prints nothing and returns 1 if openssl is missing, the connection
# fails, or it takes over 10 seconds.
_unifi_fetch_live_cert_pem() {
  local host_url="$1" out cert_pem
  out=$(mktemp) || return 1
  _unifi_fetch_live_cert_transcript "$host_url" "$out" || { rm -f "$out"; return 1; }
  cert_pem=$(openssl x509 < "$out" 2>/dev/null) || true
  rm -f "$out"
  [[ -z "$cert_pem" ]] && return 1
  printf '%s\n' "$cert_pem"
}

# _unifi_pin_from_pem <cert-pem>
# Prints the certificate's public key pin as "sha256//<base64>".
_unifi_pin_from_pem() {
  local digest
  digest=$(openssl x509 -pubkey -noout <<<"$1" 2>/dev/null \
           | openssl pkey -pubin -outform der 2>/dev/null \
           | openssl dgst -sha256 -binary 2>/dev/null \
           | openssl base64 -A 2>/dev/null) || true
  [[ -z "$digest" ]] && return 1
  printf 'sha256//%s\n' "$digest"
}

# unifi_fetch_cert_pin <host-url>
# Prints host-url's current certificate as a "sha256//<base64>" pin
# (curl --pinnedpubkey format). Same failure modes as
# _unifi_fetch_live_cert_pem. TOFU - not itself a security check.
unifi_fetch_cert_pin() {
  local host_url="$1" cert_pem pin
  cert_pem=$(_unifi_fetch_live_cert_pem "$host_url") || return 1

  pin=$(_unifi_pin_from_pem "$cert_pem") || return 1
  printf '%s\n' "$pin"
}

# _unifi_cert_pem_is_valid_now <cert-pem>
# True if cert-pem is currently within its validity window (not expired,
# not yet valid). curl's own date checks are disabled by -k in pin mode
# (see _unifi_curl_opts), so without this, an expired-but-correctly-pinned
# certificate would be accepted forever. Compares the dates itself rather
# than using "openssl verify": that needs -partial_chain for a pinned
# non-CA certificate, which macOS's LibreSSL does not have. Unreadable
# dates count as not valid.
_unifi_cert_pem_is_valid_now() {
  openssl x509 -noout -startdate -enddate <<<"$1" 2>/dev/null \
    | awk -v now="$(date -u '+%Y%m%d%H%M%S')" '
        # "notBefore=Jul  7 14:28:48 2026 GMT" -> 20260707142848
        {
          split($0, kv, "=")
          split(kv[2], d, " ")
          month = (index("JanFebMarAprMayJunJulAugSepOctNovDec", d[1]) + 2) / 3
          gsub(/:/, "", d[3])
          when[kv[1]] = sprintf("%04d%02d%02d%06d", d[4], month, d[2], d[3]) + 0
        }
        END {
          from = when["notBefore"]; to = when["notAfter"]
          exit !(from > 0 && to > 0 && from <= now + 0 && now + 0 <= to)
        }
      '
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
# Follows redirects and prints the redirect count and final URL on two
# lines, so ./get_cert_pin.sh pins wherever a http:// argument actually
# lands. Prints nothing and returns 1 if the request fails entirely.
unifi_resolve_final_url() {
  local url="$1" out
  out=$(curl -sL -k --tlsv1.2 -o /dev/null -w '%{num_redirects}\n%{url_effective}' \
    --connect-timeout 10 --max-time 20 --max-redirs 5 "$url" 2>/dev/null) || return 1
  [[ -z "$out" ]] && return 1
  printf '%s\n' "$out"
}

# _unifi_pin_matches_any <pin> <configured>: is pin one of configured's
# ';'-separated entries? Manual split rather than `read -ra`, which bash
# and zsh spell differently.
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
# prints subject=/issuer=/notAfter=/pin=/valid=/trusted= lines
# ("trusted" is the transcript's own "Verify return code" against the
# system CA store). One connection total - a second one just to check
# trust is noticeably slow against a slow controller. Same failure
# modes as _unifi_fetch_live_cert_pem.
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
  pin=$(_unifi_pin_from_pem "$cert_pem") || return 1

  valid=false
  _unifi_cert_pem_is_valid_now "$cert_pem" && valid=true

  printf 'subject=%s\n' "$subject"
  printf 'issuer=%s\n' "$issuer"
  printf 'notAfter=%s\n' "$not_after"
  printf 'pin=%s\n' "$pin"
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
  local resp segment curl_rc=0
  resp=$(_unifi_request "$host" "$api_key" "$verify_cert" GET "/api/self/sites") || curl_rc=$?
  # 60/90: the TLS failures _unifi_request has already explained.
  case "$curl_rc" in 60|90) return 1 ;; esac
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
  _unifi_site_request "$1" GET "/stat/device"
}

# Prints the API's response. Fails if the controller did not accept the
# change, not just if the request could not be sent.
unifi_set_device_disabled() {
  local site_json="$1" device_id="$2" disabled="$3"
  local resp rc=0
  if ! _unifi_is_object_id "$device_id"; then
    echo "[ERROR] '$device_id' is not a valid UniFi device id (expected 24 hex characters)" >&2
    return 1
  fi
  if [[ "$disabled" != "true" && "$disabled" != "false" ]]; then
    echo "[ERROR] disabled must be 'true' or 'false', got: $disabled" >&2
    return 1
  fi
  resp=$(_unifi_site_request "$site_json" PUT "/rest/device/$device_id" \
    -d "{\"disabled\": $disabled}") || rc=$?
  printf '%s\n' "$resp"
  (( rc != 0 )) && return "$rc"
  if [[ "$(jq -r '.meta.rc // "unknown"' <<<"$resp" 2>/dev/null)" != "ok" ]]; then
    echo "[ERROR] The controller did not accept the change to device '$device_id'." >&2
    return 1
  fi
}

unifi_list_firewall_groups() {
  _unifi_site_request "$1" GET "/rest/firewallgroup"
}

# Creates a new (empty) firewall group and prints its new group_id.
# Prints nothing and returns 1 on failure. UniFi does not allow two
# firewall groups on the same site to share a name; if creation fails for
# that reason, prints a specific, actionable message instead of the raw
# API error. The returned id is validated before use - a response that
# doesn't carry a well-formed id is treated as a failure, never persisted.
unifi_create_firewall_group() {
  local site_json="$1" name="$2" group_type="$3"
  local resp gid msg curl_rc=0
  resp=$(jq -n --arg name "$name" --arg type "$group_type" \
           '{name: $name, group_type: $type, group_members: []}' \
         | _unifi_site_request "$site_json" POST "/rest/firewallgroup" \
             -H "Content-Type: application/json" -d @-) || curl_rc=$?
  case "$curl_rc" in 60|90) return 1 ;; esac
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
  local resp rc curl_rc=0
  if ! _unifi_is_object_id "$group_id"; then
    echo "[ERROR] '$group_id' is not a valid UniFi group id (expected 24 hex characters); refusing to update '$name'" >&2
    return 1
  fi
  resp=$(jq -Rn --arg name "$name" --arg type "$group_type" \
           '{name: $name, group_type: $type, group_members: [inputs]}' "$members_file" \
         | _unifi_site_request "$site_json" PUT "/rest/firewallgroup/$group_id" \
             -H "Content-Type: application/json" -d @-) || curl_rc=$?
  case "$curl_rc" in 60|90) return 1 ;; esac
  rc=$(jq -r '.meta.rc // "unknown"' <<<"$resp" 2>/dev/null)
  if [[ "$rc" != "ok" ]]; then
    echo "[ERROR] Update failed for '$name': ${resp:0:300}" >&2
    return 1
  fi
}
