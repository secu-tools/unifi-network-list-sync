#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Tests for lib/unifi_api.sh - specifically the duplicate-group-name
# detection in unifi_create_firewall_group. No real network or UniFi
# controller is involved: curl is replaced with a shell function that
# returns a canned response (a bash function shadows the external `curl`
# command for any simple invocation).

source "$ROOT_DIR/lib/unifi_api.sh"

_fake_site_json() {
  echo '{"host":"https://10.0.0.1","api_key":"k","unifi_site":"default","verify_cert":false}'
}

teardown() {
  unset -f curl 2>/dev/null || true
}

# Regression test: jq's "//" treats a JSON `false` the same as null/
# missing, so ".verify_cert // true" would have silently turned an
# explicit "verify_cert": false back into "true" - this must read it
# as false, observed via the curl flags it produces (-k for false,
# nothing for true).
test_site_vars_reads_an_explicit_false_verify_cert_correctly() {
  local _host _api_key _site _verify_cert
  _unifi_site_vars "$(_fake_site_json)"
  assert_eq "false" "$_verify_cert"
}

test_site_vars_defaults_verify_cert_to_true_when_absent() {
  local _host _api_key _site _verify_cert
  _unifi_site_vars '{"host":"https://10.0.0.1","api_key":"k","unifi_site":"default"}'
  assert_eq "true" "$_verify_cert"
}

test_site_vars_treats_a_null_verify_cert_as_not_set() {
  # It must verify, like a missing one - not fall through to -k.
  local _host _api_key _site _verify_cert
  _unifi_site_vars '{"host":"https://10.0.0.1","api_key":"k","unifi_site":"default","verify_cert":null}'
  assert_eq "true" "$_verify_cert"
}

test_requests_pass_the_api_key_through_a_pipe_not_a_file_or_argv() {
  local log
  log=$(mktemp)
  curl() {
    printf '%s\n' "$*" > "$log"
    while [[ $# -gt 0 ]]; do
      if [[ "$1" == "-K" ]]; then
        [[ -f "$2" ]] && echo "regular file" >> "$log"
        cat "$2" >> "$log"
      fi
      shift
    done
  }
  unifi_list_devices '{"host":"https://10.0.0.1","api_key":"sekret","unifi_site":"default"}'
  local argv rest
  argv=$(sed -n '1p' "$log")
  rest=$(sed -n '2,$p' "$log")
  rm -f "$log"
  assert_not_contains "$argv" "sekret"
  assert_eq 'header = "X-API-KEY: sekret"' "$rest"
}

test_set_device_disabled_fails_when_the_controller_refuses() {
  curl() { echo '{"meta":{"rc":"error","msg":"api.err.NoPermission"},"data":[]}'; }
  local output rc=0
  output=$(unifi_set_device_disabled "$(_fake_site_json)" "64f000000000000000000abc" true 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "api.err.NoPermission"
}

test_set_device_disabled_succeeds_when_the_controller_accepts() {
  curl() { echo '{"meta":{"rc":"ok"},"data":[]}'; }
  local rc=0
  unifi_set_device_disabled "$(_fake_site_json)" "64f000000000000000000abc" true >/dev/null || rc=$?
  assert_status 0 "$rc"
}

test_create_firewall_group_detects_name_already_exists() {
  curl() { cat >/dev/null; echo '{"meta":{"rc":"error","msg":"api.err.NameAlreadyExists"},"data":[]}'; }
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_create_firewall_group "$site" "Firehol Level 1-1" address-group 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "already exists"
  assert_contains "$output" "Firehol Level 1-1"
  assert_contains "$output" "api.err.NameAlreadyExists"
}

test_create_firewall_group_duplicate_message_is_a_single_line() {
  curl() { cat >/dev/null; echo '{"meta":{"rc":"error","msg":"api.err.FirewallGroupExisted"},"data":[]}'; }
  local site output rc=0 line_count
  site=$(_fake_site_json)
  output=$(unifi_create_firewall_group "$site" "Cloudflare IPv4" address-group 2>&1) || rc=$?
  assert_status 1 "$rc"
  line_count=$(printf '%s\n' "$output" | wc -l | tr -d '[:space:]')
  assert_eq "1" "$line_count" "duplicate-name error should be exactly one line"
}

test_create_firewall_group_detects_duplicate_wording_case_insensitively() {
  curl() { cat >/dev/null; echo '{"meta":{"rc":"error","msg":"Error: DUPLICATE name for group"},"data":[]}'; }
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_create_firewall_group "$site" "Some Group" address-group 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "already exists"
}

test_create_firewall_group_shows_raw_error_for_unrelated_failures() {
  curl() { cat >/dev/null; echo '{"meta":{"rc":"error","msg":"api.err.Invalid"},"data":[]}'; }
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_create_firewall_group "$site" "Some Group" address-group 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "Failed to create firewall group"
  assert_not_contains "$output" "already exists"
}

test_create_firewall_group_succeeds_and_prints_the_new_id() {
  curl() { cat >/dev/null; echo '{"meta":{"rc":"ok"},"data":[{"_id":"64f000000000000000000abc"}]}'; }
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_create_firewall_group "$site" "Some Group" address-group) || rc=$?
  assert_status 0 "$rc"
  assert_eq "64f000000000000000000abc" "$output"
}

test_create_firewall_group_rejects_a_malformed_id_in_the_response() {
  # A well-behaved controller returns a 24-hex object id. Anything else
  # (e.g. a path-traversal-looking string from a compromised or
  # impersonated controller) must be refused, never persisted or spliced
  # into later request URLs.
  curl() { cat >/dev/null; echo '{"meta":{"rc":"ok"},"data":[{"_id":"../rest/other-endpoint"}]}'; }
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_create_firewall_group "$site" "Some Group" address-group 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "unexpected id"
}

test_replace_firewall_group_rejects_a_malformed_group_id() {
  # No curl fake needed: the id check must fail before any request is made.
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_replace_firewall_group "$site" "not-a-real-id" "Some Group" address-group /dev/null 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "not a valid UniFi group id"
}

test_replace_firewall_group_accepts_a_valid_group_id() {
  curl() { cat >/dev/null; echo '{"meta":{"rc":"ok"},"data":[]}'; }
  local site rc=0
  site=$(_fake_site_json)
  unifi_replace_firewall_group "$site" "64f000000000000000000abc" "Some Group" address-group /dev/null || rc=$?
  assert_status 0 "$rc"
}

test_set_device_disabled_rejects_a_malformed_device_id() {
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_set_device_disabled "$site" "abc/../123" true 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "not a valid UniFi device id"
}

test_set_device_disabled_rejects_a_non_boolean_disabled_value() {
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_set_device_disabled "$site" "64f000000000000000000abc" maybe 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "must be 'true' or 'false'"
}

test_resolve_site_segment_returns_a_normal_segment() {
  curl() { cat >/dev/null; echo '{"data":[{"name":"default","desc":"Main Site"}]}'; }
  local output rc=0
  output=$(unifi_resolve_site_segment "https://10.0.0.1" k false "Main Site") || rc=$?
  assert_status 0 "$rc"
  assert_eq "default" "$output"
}

test_resolve_site_segment_rejects_a_suspicious_segment() {
  curl() { cat >/dev/null; echo '{"data":[{"name":"default/../../evil","desc":"Main Site"}]}'; }
  local output rc=0
  output=$(unifi_resolve_site_segment "https://10.0.0.1" k false "Main Site" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "unexpected site identifier"
}

# --- verify_cert modes: _unifi_curl_opts ---------------------------------

_curl_opts_joined() {
  _unifi_curl_opts "$1"
  printf '%s|' "${_UNIFI_CURL_OPTS[@]}"
}

test_curl_opts_skips_verification_when_verify_cert_is_false() {
  local joined
  joined=$(_curl_opts_joined "false")
  assert_contains "$joined" "-k|"
  assert_not_contains "$joined" "--pinnedpubkey"
}

test_curl_opts_skips_verification_when_verify_cert_is_absent() {
  local joined
  joined=$(_curl_opts_joined "")
  assert_contains "$joined" "-k|"
}

test_curl_opts_verify_normally_for_true_and_system() {
  local mode joined
  for mode in true system; do
    joined=$(_curl_opts_joined "$mode")
    assert_not_contains "$joined" "-k|" "mode=$mode"
    assert_not_contains "$joined" "--pinnedpubkey" "mode=$mode"
  done
}

test_curl_opts_pins_and_skips_chain_check_for_a_sha256_pin() {
  local joined
  joined=$(_curl_opts_joined "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
  assert_contains "$joined" "-k|"
  assert_contains "$joined" "--pinnedpubkey|sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=|"
}

test_curl_opts_pins_carry_through_multiple_semicolon_separated_pins() {
  local joined
  joined=$(_curl_opts_joined "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=;sha256//BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
  assert_contains "$joined" "--pinnedpubkey|sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=;sha256//BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=|"
}

test_curl_opts_enforce_a_tls_1_2_minimum_in_every_mode() {
  # The floor applies in every verify_cert mode, including false/pin.
  local mode
  for mode in true system false "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="; do
    assert_contains "$(_curl_opts_joined "$mode")" "--tlsv1.2|" "mode=$mode"
  done
}

test_curl_opts_still_suppresses_stdout_but_not_stderr() {
  # -S alongside -s: silent response body, but curl's own error text still
  # reaches stderr (see the comment on _unifi_curl_opts).
  local joined
  joined=$(_curl_opts_joined "false")
  assert_contains "$joined" "-sS|"
}

# --- TLS failure reporting: _unifi_report_tls_failure --------------------

test_report_tls_failure_explains_a_failed_chain_verification() {
  local output rc=0
  output=$(_unifi_report_tls_failure 60 "https://10.0.0.1" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "TLS verification failed"
  assert_contains "$output" "https://10.0.0.1"
}

test_report_tls_failure_explains_a_pin_mismatch() {
  local output rc=0
  output=$(_unifi_report_tls_failure 90 "https://10.0.0.1" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "pin mismatch"
}

test_report_tls_failure_is_silent_and_succeeds_for_a_successful_request() {
  local output rc=0
  output=$(_unifi_report_tls_failure 0 "https://10.0.0.1" 2>&1) || rc=$?
  assert_status 0 "$rc"
  assert_empty "$output"
}

test_report_tls_failure_is_silent_for_an_unrelated_curl_error() {
  # e.g. 7 = "couldn't connect" - not a TLS problem, so this project's own
  # TLS-specific message must stay out of the way of the caller's own
  # (usually more generic) error handling for it.
  local output rc=0
  output=$(_unifi_report_tls_failure 7 "https://10.0.0.1" 2>&1) || rc=$?
  assert_status 0 "$rc"
  assert_empty "$output"
}

test_list_firewall_groups_reports_a_specific_error_on_pin_mismatch() {
  curl() { cat >/dev/null; return 90; }
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_list_firewall_groups "$site" 2>&1) || rc=$?
  assert_status 90 "$rc"
  assert_contains "$output" "pin mismatch"
}

test_list_firewall_groups_reports_a_specific_error_on_verification_failure() {
  curl() { cat >/dev/null; return 60; }
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_list_firewall_groups "$site" 2>&1) || rc=$?
  assert_status 60 "$rc"
  assert_contains "$output" "TLS verification failed"
}

test_create_firewall_group_reports_a_specific_error_on_pin_mismatch() {
  curl() { cat >/dev/null; return 90; }
  local site output rc=0
  site=$(_fake_site_json)
  output=$(unifi_create_firewall_group "$site" "Some Group" address-group 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "pin mismatch"
  # The TLS-specific message takes over entirely - it must not also fall
  # through to the generic "Failed to create firewall group" message.
  assert_not_contains "$output" "Failed to create firewall group"
}

# --- Certificate pin discovery -------------------------------------------

test_parse_hostport_defaults_to_port_443() {
  local output host port
  output=$(_unifi_parse_hostport "https://192.168.1.1")
  host=$(sed -n '1p' <<<"$output")
  port=$(sed -n '2p' <<<"$output")
  assert_eq "192.168.1.1" "$host"
  assert_eq "443" "$port"
}

test_parse_hostport_reads_an_explicit_port() {
  local output port
  output=$(_unifi_parse_hostport "https://192.168.1.1:8443")
  port=$(sed -n '2p' <<<"$output")
  assert_eq "8443" "$port"
}

test_parse_hostport_handles_a_bracketed_ipv6_host() {
  local output host port
  output=$(_unifi_parse_hostport "https://[fe80::1]:8443")
  host=$(sed -n '1p' <<<"$output")
  port=$(sed -n '2p' <<<"$output")
  assert_eq "fe80::1" "$host"
  assert_eq "8443" "$port"
}

test_parse_hostport_handles_a_bracketed_ipv6_host_without_a_port() {
  local output host port
  output=$(_unifi_parse_hostport "https://[fe80::1]")
  host=$(sed -n '1p' <<<"$output")
  port=$(sed -n '2p' <<<"$output")
  assert_eq "fe80::1" "$host"
  assert_eq "443" "$port"
}

test_parse_hostport_strips_a_trailing_path() {
  # unifi_resolve_final_url's output (curl's %{url_effective}) always
  # includes at least a trailing "/" - this must not end up as part of
  # the hostname passed to openssl -connect/-servername.
  local output host
  output=$(_unifi_parse_hostport "https://example.com/")
  host=$(sed -n '1p' <<<"$output")
  assert_eq "example.com" "$host"
}

test_parse_hostport_strips_a_trailing_path_and_query() {
  local output host port
  output=$(_unifi_parse_hostport "https://192.168.1.1:8443/path?x=1")
  host=$(sed -n '1p' <<<"$output")
  port=$(sed -n '2p' <<<"$output")
  assert_eq "192.168.1.1" "$host"
  assert_eq "8443" "$port"
}

# --- _unifi_run_with_timeout ------------------------------------------------
#
# These run a real command and assert on wall-clock time - the bash bug
# this function's shape avoids (see its comment) only reproduces with a
# real job, called through $(...) like every real caller does.

test_run_with_timeout_returns_promptly_for_a_fast_command() {
  local out start end elapsed
  out=$(mktemp)
  _fast() { _unifi_run_with_timeout 5 "$out" sh -c 'echo hello'; }
  start=$(date +%s)
  _fast >/dev/null
  end=$(date +%s)
  elapsed=$(( end - start ))
  assert_eq "hello" "$(cat "$out")"
  if (( elapsed > 2 )); then
    echo "    took ${elapsed}s for a command that finishes instantly (5s bound) - the fast path is blocking on the full timeout" >&2
    return 1
  fi
  rm -f "$out"
}

test_run_with_timeout_bounds_a_command_that_never_completes() {
  local out start end elapsed
  out=$(mktemp)
  _hang() { _unifi_run_with_timeout 2 "$out" sleep 30; }
  start=$(date +%s)
  _hang >/dev/null
  end=$(date +%s)
  elapsed=$(( end - start ))
  if (( elapsed > 5 )); then
    echo "    took ${elapsed}s against a 2s bound - not actually bounding a hung command" >&2
    return 1
  fi
  rm -f "$out"
}

# --- _unifi_pin_matches_any (get_cert_pin.sh's already-configured check) --

test_pin_matches_any_true_for_a_single_matching_pin() {
  local rc=0
  _unifi_pin_matches_any "sha256//AAA=" "sha256//AAA=" || rc=$?
  assert_status 0 "$rc"
}

test_pin_matches_any_false_for_a_single_non_matching_pin() {
  local rc=0
  _unifi_pin_matches_any "sha256//AAA=" "sha256//BBB=" || rc=$?
  assert_status 1 "$rc"
}

test_pin_matches_any_finds_a_match_among_several_semicolon_separated_pins() {
  local rc=0
  _unifi_pin_matches_any "sha256//BBB=" "sha256//AAA=;sha256//BBB=;sha256//CCC=" || rc=$?
  assert_status 0 "$rc"
}

test_pin_matches_any_false_when_none_of_several_pins_match() {
  local rc=0
  _unifi_pin_matches_any "sha256//ZZZ=" "sha256//AAA=;sha256//BBB=" || rc=$?
  assert_status 1 "$rc"
}

# Fakes just enough of the openssl CLI surface unifi_fetch_cert_pin/
# unifi_fetch_cert_details actually invokes (s_client, x509, pkey, dgst,
# base64) to exercise them without any real network connection - the same
# curl-shadowing technique the rest of this file uses, applied to openssl.
_fake_openssl_with_valid_cert() {
  openssl() {
    case "$1" in
      s_client) echo "-----BEGIN CERTIFICATE-----FAKE-----END CERTIFICATE-----" ;;
      x509)
        if [[ "$*" == *-pubkey* ]]; then
          echo "-----BEGIN PUBLIC KEY-----FAKEKEY-----END PUBLIC KEY-----"
        elif [[ "$*" == *-subject* ]]; then
          echo "subject=CN=controller.local"
        elif [[ "$*" == *-issuer* ]]; then
          echo "issuer=CN=controller.local"
        elif [[ "$*" == *-startdate* ]]; then
          printf 'notBefore=Jan  1 00:00:00 %s GMT\nnotAfter=Jan  1 00:00:00 %s GMT\n' 2020 2099
        elif [[ "$*" == *-enddate* ]]; then
          echo "notAfter=Jan  1 00:00:00 2099 GMT"
        else
          cat
        fi
        ;;
      pkey) cat ;;
      # dgst/base64 must drain stdin (cat >/dev/null) like the real
      # commands do - echoing without reading starves the pipe and turns
      # into a spurious SIGPIPE/141 failure under zsh with pipefail.
      dgst) cat >/dev/null; printf 'FAKE_DIGEST_BYTES' ;;
      base64) cat >/dev/null; echo "tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM=" ;;
      *) command openssl "$@" ;;
    esac
  }
}

# Same as above, but the certificate is expired - only the dates differ.
_fake_openssl_with_expired_cert() {
  _fake_openssl_with_valid_cert
  openssl() {
    case "$1" in
      s_client) echo "-----BEGIN CERTIFICATE-----FAKE-----END CERTIFICATE-----" ;;
      x509)
        if [[ "$*" == *-pubkey* ]]; then
          echo "-----BEGIN PUBLIC KEY-----FAKEKEY-----END PUBLIC KEY-----"
        elif [[ "$*" == *-subject* ]]; then
          echo "subject=CN=controller.local"
        elif [[ "$*" == *-issuer* ]]; then
          echo "issuer=CN=controller.local"
        elif [[ "$*" == *-startdate* ]]; then
          printf 'notBefore=Jan  1 00:00:00 %s GMT\nnotAfter=Jan  1 00:00:00 %s GMT\n' 2019 2020
        elif [[ "$*" == *-enddate* ]]; then
          echo "notAfter=Jan  1 00:00:00 2020 GMT"
        else
          cat
        fi
        ;;
      pkey) cat ;;
      dgst) cat >/dev/null; printf 'FAKE_DIGEST_BYTES' ;;
      base64) cat >/dev/null; echo "tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM=" ;;
      *) command openssl "$@" ;;
    esac
  }
}

_fake_openssl_with_no_connection() {
  # A failed/timed-out connection: s_client produces nothing, so every
  # later stage in the pipeline gets empty input.
  openssl() {
    case "$1" in
      s_client) : ;;
      x509|pkey|dgst|base64) cat >/dev/null ;;
      *) command openssl "$@" ;;
    esac
  }
}

test_fetch_cert_pin_prints_the_pin_for_a_reachable_host() {
  _fake_openssl_with_valid_cert
  local output rc=0
  output=$(unifi_fetch_cert_pin "https://10.0.0.1") || rc=$?
  unset -f openssl
  assert_status 0 "$rc"
  assert_eq "sha256//tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM=" "$output"
}

test_fetch_cert_pin_fails_cleanly_when_the_connection_never_completes() {
  # Regression test: this pipeline used to compute the SHA-256 hash of
  # zero bytes (a perfectly valid-looking, but completely bogus, pin) on
  # a failed connection instead of actually failing. A connection failure
  # must never produce output that looks like a legitimate pin.
  _fake_openssl_with_no_connection
  local output rc=0
  output=$(unifi_fetch_cert_pin "https://10.0.0.1") || rc=$?
  unset -f openssl
  assert_status 1 "$rc"
  assert_empty "$output"
  assert_not_contains "$output" "47DEQpj8HBSa"
}

test_fetch_cert_pin_fails_when_openssl_is_unavailable() {
  local output rc=0
  output=$(PATH="/nonexistent" unifi_fetch_cert_pin "https://10.0.0.1") || rc=$?
  assert_status 1 "$rc"
  assert_empty "$output"
}

test_fetch_cert_details_prints_subject_issuer_expiry_and_pin() {
  _fake_openssl_with_valid_cert
  local output rc=0
  output=$(unifi_fetch_cert_details "https://10.0.0.1") || rc=$?
  unset -f openssl
  assert_status 0 "$rc"
  assert_contains "$output" "subject=CN=controller.local"
  assert_contains "$output" "issuer=CN=controller.local"
  assert_contains "$output" "notAfter=Jan  1 00:00:00 2099 GMT"
  assert_contains "$output" "pin=sha256//tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM="
  assert_contains "$output" "valid=true"
  # The fake s_client transcript has no "Verify return code" line, same
  # as a self-signed cert's real transcript would - not system-trusted.
  assert_contains "$output" "trusted=false"
}

test_fetch_cert_details_reports_trusted_true_when_the_system_verifies_it() {
  openssl() {
    case "$1" in
      s_client) printf '%s\n%s\n' "-----BEGIN CERTIFICATE-----FAKE-----END CERTIFICATE-----" "Verify return code: 0 (ok)" ;;
      x509)
        if [[ "$*" == *-pubkey* ]]; then
          echo "-----BEGIN PUBLIC KEY-----FAKEKEY-----END PUBLIC KEY-----"
        elif [[ "$*" == *-subject* ]]; then
          echo "subject=CN=controller.local"
        elif [[ "$*" == *-issuer* ]]; then
          echo "issuer=CN=controller.local"
        elif [[ "$*" == *-startdate* ]]; then
          printf 'notBefore=Jan  1 00:00:00 %s GMT\nnotAfter=Jan  1 00:00:00 %s GMT\n' 2020 2099
        elif [[ "$*" == *-enddate* ]]; then
          echo "notAfter=Jan  1 00:00:00 2099 GMT"
        else
          cat
        fi
        ;;
      pkey) cat ;;
      dgst) cat >/dev/null; printf 'FAKE_DIGEST_BYTES' ;;
      base64) cat >/dev/null; echo "tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM=" ;;
      *) command openssl "$@" ;;
    esac
  }
  local output rc=0
  output=$(unifi_fetch_cert_details "https://10.0.0.1") || rc=$?
  unset -f openssl
  assert_status 0 "$rc"
  assert_contains "$output" "trusted=true"
}

test_fetch_cert_details_opens_only_one_connection() {
  # Regression test: this used to fetch the cert and check system trust
  # as two separate connections (_unifi_fetch_live_cert_pem, then
  # _unifi_cert_trusted_by_system) - twice the latency against a
  # slow-to-answer controller for no reason, since both come from the
  # same openssl s_client transcript.
  local calls_file
  calls_file=$(mktemp)
  openssl() {
    case "$1" in
      s_client)
        echo x >> "$calls_file"
        printf '%s\n%s\n' "-----BEGIN CERTIFICATE-----FAKE-----END CERTIFICATE-----" "Verify return code: 0 (ok)"
        ;;
      x509)
        if [[ "$*" == *-pubkey* ]]; then
          echo "-----BEGIN PUBLIC KEY-----FAKEKEY-----END PUBLIC KEY-----"
        else
          cat
        fi
        ;;
      pkey) cat ;;
      dgst) cat >/dev/null; printf 'FAKE_DIGEST_BYTES' ;;
      base64) cat >/dev/null; echo "tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM=" ;;
      *) command openssl "$@" ;;
    esac
  }
  unifi_fetch_cert_details "https://10.0.0.1" >/dev/null
  unset -f openssl
  assert_eq "1" "$(wc -l < "$calls_file" | tr -d '[:space:]')"
  rm -f "$calls_file"
}

test_fetch_cert_details_reports_valid_false_for_an_expired_cert() {
  _fake_openssl_with_expired_cert
  local output rc=0
  output=$(unifi_fetch_cert_details "https://10.0.0.1") || rc=$?
  unset -f openssl
  assert_status 0 "$rc"
  assert_contains "$output" "valid=false"
}

test_fetch_cert_details_fails_cleanly_when_the_connection_never_completes() {
  _fake_openssl_with_no_connection
  local output rc=0
  output=$(unifi_fetch_cert_details "https://10.0.0.1") || rc=$?
  unset -f openssl
  assert_status 1 "$rc"
  assert_empty "$output"
}

# --- _unifi_cert_pem_is_valid_now: real certs, no stubbing ---------------
#
# Generated fresh (fast - EC keys) so these exercise the dates the
# installed openssl really prints, not a canned answer - this is the part
# that must behave exactly like normal TLS verification would, since
# curl's own date checks are disabled by -k in pin mode.
#
# These need the real openssl CLI, so they skip where it is missing
# (e.g. a stock Alpine container). CI always has openssl, so no coverage
# is silently lost there.

_skip_if_no_openssl() {
  command -v openssl >/dev/null 2>&1
}

# _epoch_to_ca_date <epoch-seconds>: prints it in the "YYMMDDHHMMSSZ"
# form (2-digit year) openssl ca's -startdate/-enddate take. GNU date
# first, BSD date (macOS) as fallback - same pattern as
# lib/permissions.sh's _perm_mode.
_epoch_to_ca_date() {
  local epoch="$1"
  date -u -d "@$epoch" '+%y%m%d%H%M%SZ' 2>/dev/null || date -u -r "$epoch" '+%y%m%d%H%M%SZ'
}

# _gen_cert_with_offset_days <not_before_days_from_now> <not_after_days_from_now>
# Prints a self-signed EC certificate's PEM with the given validity
# window (either bound may be negative, for an already-past date).
#
# Goes through `openssl ca -selfsign` (a CSR self-signed via a throwaway
# one-cert CA database) rather than the simpler `openssl req -x509
# -not_before/-not_after`: those two req flags do not exist before
# OpenSSL 3.1 - Ubuntu 22.04's stock OpenSSL (3.0.2, still what a lot of
# CI images ship) silently fails to generate anything with them, which
# then made the *_false tests here pass for the wrong reason (a broken,
# empty certificate is "invalid" same as a genuinely expired one - only
# the *_true test actually caught it). `ca -startdate/-enddate` has been
# there since long before either version.
_gen_cert_with_offset_days() {
  local nb_days="$1" na_days="$2" now nb na dir
  now=$(date -u +%s)
  nb=$(_epoch_to_ca_date $(( now + nb_days * 86400 )))
  na=$(_epoch_to_ca_date $(( now + na_days * 86400 )))
  dir=$(mktemp -d)
  : > "$dir/index.txt"
  echo 1000 > "$dir/serial"
  # Only the fields openssl actually errors out without - -enddate is
  # always given explicitly below, so default_days (etc.) are never
  # consulted.
  cat > "$dir/ca.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
database = $dir/index.txt
serial = $dir/serial
new_certs_dir = $dir
default_md = sha256
policy = policy_any
[ policy_any ]
commonName = supplied
[ req ]
distinguished_name = req_distinguished_name
prompt = no
[ req_distinguished_name ]
CN = test
EOF
  openssl ecparam -name prime256v1 -genkey -noout -out "$dir/key.pem" 2>/dev/null
  openssl req -new -key "$dir/key.pem" -out "$dir/csr.pem" -config "$dir/ca.cnf" 2>/dev/null
  openssl ca -config "$dir/ca.cnf" -selfsign -in "$dir/csr.pem" -out "$dir/cert.pem" \
    -keyfile "$dir/key.pem" -startdate "$nb" -enddate "$na" \
    -batch -notext >/dev/null 2>&1
  cat "$dir/cert.pem"
  rm -rf "$dir"
}

test_cert_pem_is_valid_now_true_for_a_currently_valid_cert() {
  _skip_if_no_openssl || return 0
  local cert rc=0
  cert=$(_gen_cert_with_offset_days -1 30)
  _unifi_cert_pem_is_valid_now "$cert" || rc=$?
  assert_status 0 "$rc"
}

test_cert_pem_is_valid_now_false_for_an_expired_cert() {
  _skip_if_no_openssl || return 0
  # Contract is "0 = valid, nonzero = invalid" - the if/else normalizes
  # the specific nonzero code rather than asserting on it.
  local cert rc
  cert=$(_gen_cert_with_offset_days -10 -1)
  if _unifi_cert_pem_is_valid_now "$cert"; then rc=0; else rc=1; fi
  assert_status 1 "$rc"
}

test_cert_pem_is_valid_now_false_for_a_not_yet_valid_cert() {
  _skip_if_no_openssl || return 0
  local cert rc
  cert=$(_gen_cert_with_offset_days 10 20)
  if _unifi_cert_pem_is_valid_now "$cert"; then rc=0; else rc=1; fi
  assert_status 1 "$rc"
}

# --- _unifi_check_pin_cert_validity ---------------------------------------

test_check_pin_cert_validity_passes_for_a_currently_valid_cert() {
  _skip_if_no_openssl || return 0
  local cert rc=0
  cert=$(_gen_cert_with_offset_days -1 30)
  _unifi_fetch_live_cert_pem() { printf '%s\n' "$cert"; }
  local output
  output=$(_unifi_check_pin_cert_validity "https://10.0.0.1" 2>&1) || rc=$?
  unset -f _unifi_fetch_live_cert_pem
  assert_status 0 "$rc"
  assert_empty "$output"
}

test_check_pin_cert_validity_fails_for_an_expired_cert() {
  _skip_if_no_openssl || return 0
  local cert rc=0
  cert=$(_gen_cert_with_offset_days -10 -1)
  _unifi_fetch_live_cert_pem() { printf '%s\n' "$cert"; }
  local output
  output=$(_unifi_check_pin_cert_validity "https://10.0.0.1" 2>&1) || rc=$?
  unset -f _unifi_fetch_live_cert_pem
  assert_status 1 "$rc"
  assert_contains "$output" "not currently valid"
}

test_check_pin_cert_validity_fails_for_a_not_yet_valid_cert() {
  _skip_if_no_openssl || return 0
  local cert rc=0
  cert=$(_gen_cert_with_offset_days 10 20)
  _unifi_fetch_live_cert_pem() { printf '%s\n' "$cert"; }
  local output
  output=$(_unifi_check_pin_cert_validity "https://10.0.0.1" 2>&1) || rc=$?
  unset -f _unifi_fetch_live_cert_pem
  assert_status 1 "$rc"
  assert_contains "$output" "not currently valid"
}

test_check_pin_cert_validity_fails_when_the_cert_cannot_be_fetched() {
  _skip_if_no_openssl || return 0
  _unifi_fetch_live_cert_pem() { return 1; }
  local output rc=0
  output=$(_unifi_check_pin_cert_validity "https://10.0.0.1" 2>&1) || rc=$?
  unset -f _unifi_fetch_live_cert_pem
  assert_status 1 "$rc"
  assert_contains "$output" "Could not fetch a certificate"
}

test_check_pin_cert_validity_fails_when_openssl_is_unavailable() {
  # Pin mode's security guarantee depends on this check, unlike the
  # best-effort pin lookups - so this must be a hard failure, not a
  # silent skip.
  local output rc=0
  output=$(PATH="/nonexistent" _unifi_check_pin_cert_validity "https://10.0.0.1" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "openssl is required"
}

# --- unifi_resolve_final_url -----------------------------------------------

test_resolve_final_url_prints_the_same_url_when_there_is_no_redirect() {
  curl() { printf '0\nhttps://example.com/'; }
  local output redirects url rc=0
  output=$(unifi_resolve_final_url "https://example.com") || rc=$?
  unset -f curl
  assert_status 0 "$rc"
  redirects=$(sed -n '1p' <<<"$output")
  url=$(sed -n '2p' <<<"$output")
  assert_eq "0" "$redirects"
  assert_eq "https://example.com/" "$url"
}

test_resolve_final_url_reports_the_redirect_count_and_landing_url() {
  curl() { printf '1\nhttps://www.example.com/'; }
  local output redirects url rc=0
  output=$(unifi_resolve_final_url "http://example.com") || rc=$?
  unset -f curl
  assert_status 0 "$rc"
  redirects=$(sed -n '1p' <<<"$output")
  url=$(sed -n '2p' <<<"$output")
  assert_eq "1" "$redirects"
  assert_eq "https://www.example.com/" "$url"
}

test_resolve_final_url_fails_when_the_request_cannot_be_completed() {
  curl() { return 6; }
  local output rc=0
  output=$(unifi_resolve_final_url "https://no-such-host.invalid" 2>&1) || rc=$?
  unset -f curl
  assert_status 1 "$rc"
  assert_empty "$output"
}

# --- _unifi_warn_if_cert_unverified ---------------------------------------

test_warn_if_cert_unverified_is_silent_for_true() {
  local output
  output=$(_unifi_warn_if_cert_unverified "true" "https://10.0.0.1" 2>&1)
  assert_empty "$output"
}

test_warn_if_cert_unverified_is_silent_for_system() {
  local output
  output=$(_unifi_warn_if_cert_unverified "system" "https://10.0.0.1" 2>&1)
  assert_empty "$output"
}

test_warn_if_cert_unverified_is_silent_for_a_pin() {
  local output
  output=$(_unifi_warn_if_cert_unverified "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" "https://10.0.0.1" 2>&1)
  assert_empty "$output"
}

test_warn_if_cert_unverified_warns_and_shows_the_live_pin_when_false() {
  _fake_openssl_with_valid_cert
  local output
  output=$(_unifi_warn_if_cert_unverified "false" "https://10.0.0.1" 2>&1)
  unset -f openssl
  assert_contains "$output" "verification is OFF"
  assert_contains "$output" "https://10.0.0.1"
  assert_contains "$output" "sha256//tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM="
}

test_warn_if_cert_unverified_warns_without_a_pin_when_it_cannot_be_fetched() {
  _fake_openssl_with_no_connection
  local output
  output=$(_unifi_warn_if_cert_unverified "false" "https://10.0.0.1" 2>&1)
  unset -f openssl
  assert_contains "$output" "verification is OFF"
  assert_contains "$output" "get_cert_pin.sh"
}

test_warn_if_cert_unverified_always_returns_0() {
  local rc=0
  _unifi_warn_if_cert_unverified "false" "https://10.0.0.1" >/dev/null 2>&1 || rc=$?
  assert_status 0 "$rc"
}
