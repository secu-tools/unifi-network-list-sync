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
