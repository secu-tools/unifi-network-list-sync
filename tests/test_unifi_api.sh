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

test_curl_opts_verifies_normally_when_verify_cert_is_true() {
  local joined
  joined=$(_curl_opts_joined "true")
  assert_not_contains "$joined" "-k|"
  assert_not_contains "$joined" "--pinnedpubkey"
}

test_curl_opts_verifies_normally_when_verify_cert_is_system() {
  local joined
  joined=$(_curl_opts_joined "system")
  assert_not_contains "$joined" "-k|"
  assert_not_contains "$joined" "--pinnedpubkey"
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
        elif [[ "$*" == *-enddate* ]]; then
          echo "notAfter=Jan  1 00:00:00 2099 GMT"
        else
          cat
        fi
        ;;
      pkey) cat ;;
      # dgst/base64 below drain their stdin (cat >/dev/null) before
      # printing their canned output, same as the real openssl commands
      # they stand in for always fully read stdin before producing
      # output. Skipping that and just echoing a fixed value regardless
      # of input starves the pipe: under zsh with pipefail, the upstream
      # stage gets SIGPIPE writing into a reader that exited without
      # consuming anything, which turns into a real (if spurious) 141
      # failure for the whole pipeline.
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
}

test_fetch_cert_details_fails_cleanly_when_the_connection_never_completes() {
  _fake_openssl_with_no_connection
  local output rc=0
  output=$(unifi_fetch_cert_details "https://10.0.0.1") || rc=$?
  unset -f openssl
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
