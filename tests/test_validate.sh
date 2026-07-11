#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/validate.sh - JSON config validation.

source "$ROOT_DIR/lib/validate.sh"

setup() {
  TMP_DIR="$(mktemp -d)"
}

teardown() {
  rm -rf "$TMP_DIR"
}

test_accepts_the_shipped_site_example_json() {
  local rc=0
  validate_site_json "$ROOT_DIR/docs/examples/site.example.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_a_site_file_with_malformed_json() {
  echo '{ this is not json' > "$TMP_DIR/bad.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/bad.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "not valid JSON"
}

test_rejects_a_site_missing_required_fields() {
  echo '{"host": "https://10.0.0.1"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "name must be"
  assert_contains "$output" "api_key must be"
}

test_rejects_a_site_with_a_non_http_host() {
  echo '{"name": "X", "host": "10.0.0.1", "api_key": "k"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "host must"
}

test_rejects_a_site_host_with_a_path_or_trailing_slash() {
  echo '{"name": "X", "host": "https://10.0.0.1/admin", "api_key": "k"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "host must"

  echo '{"name": "X", "host": "https://10.0.0.1/", "api_key": "k"}' > "$TMP_DIR/site.json"
  rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
}

test_accepts_a_site_host_with_a_port() {
  echo '{"name": "X", "host": "https://unifi.example.com:8443", "api_key": "k"}' > "$TMP_DIR/site.json"
  local rc=0
  validate_site_json "$TMP_DIR/site.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_an_api_key_containing_whitespace_or_quotes() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k k"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "api_key must not contain"

  printf '{"name": "X", "host": "https://10.0.0.1", "api_key": "k\\"k"}\n' > "$TMP_DIR/site.json"
  rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "api_key must not contain"
}

test_rejects_a_unifi_site_with_unexpected_characters() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "unifi_site": "default/../evil"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "unifi_site may only contain"
}

test_rejects_an_oversized_group_max_members() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 20000}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "group_max_members must be 10000 or less"
}

test_rejects_a_registered_group_with_a_malformed_group_id() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "groups": {"cat": [{"group_id": "../evil", "group_name": "N", "group_type": "address-group"}]}}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "group_id"
}

test_rejects_a_non_boolean_verify_cert() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": "false"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "verify_cert must be"
}

test_rejects_a_verify_cert_that_is_a_number() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": 1}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "verify_cert must be"
}

test_rejects_an_arbitrary_string_verify_cert() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": "yes-please"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "verify_cert must be"
}

test_rejects_verify_cert_system_with_the_wrong_case() {
  # Exact lowercase "system" only - accepting "System"/"SYSTEM" too would
  # mean two spellings do the same thing for no reason, and a typo like
  # "Sysytem" silently falling through to insecure "-k" mode instead of
  # being caught here would be a much worse failure mode than requiring
  # the one canonical spelling.
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": "System"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "verify_cert must be"
}

test_accepts_verify_cert_system() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": "system"}' > "$TMP_DIR/site.json"
  local rc=0
  validate_site_json "$TMP_DIR/site.json" || rc=$?
  assert_status 0 "$rc"
}

test_accepts_a_single_sha256_pin_as_verify_cert() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": "sha256//tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM="}' > "$TMP_DIR/site.json"
  local rc=0
  validate_site_json "$TMP_DIR/site.json" || rc=$?
  assert_status 0 "$rc"
}

test_accepts_two_semicolon_separated_sha256_pins_as_verify_cert() {
  # ';'-separated: curl --pinnedpubkey's own multi-pin format, used here to
  # cover both the old and new key across a controller cert rotation.
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": "sha256//tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM=;sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}' > "$TMP_DIR/site.json"
  local rc=0
  validate_site_json "$TMP_DIR/site.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_a_pin_that_is_too_short_to_be_a_real_sha256_hash() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": "sha256//tooshort="}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "verify_cert must be"
}

test_rejects_a_pin_missing_its_base64_padding() {
  # 43 chars with no trailing '=' - one short of a real 32-byte sha256
  # digest's base64 encoding, which always pads to a multiple of 4.
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": "sha256//tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDMx"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "verify_cert must be"
}

test_rejects_a_pin_with_a_trailing_semicolon() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "verify_cert": "sha256//tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM=;"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "verify_cert must be"
}

test_accepts_a_missing_verify_cert() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k"}' > "$TMP_DIR/site.json"
  local rc=0
  validate_site_json "$TMP_DIR/site.json" || rc=$?
  assert_status 0 "$rc"
}

test_accepts_an_http_host_with_verify_cert_false() {
  echo '{"name": "X", "host": "http://10.0.0.1", "api_key": "k", "verify_cert": false}' > "$TMP_DIR/site.json"
  local rc=0
  validate_site_json "$TMP_DIR/site.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_an_http_host_without_verify_cert_false() {
  # verify_cert defaults to true (normal CA verification) when absent -
  # nonsensical over plain http, so this must be caught, not silently
  # accepted with a default that could never actually work.
  echo '{"name": "X", "host": "http://10.0.0.1", "api_key": "k"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "cannot verify cert with http"
}

test_rejects_an_http_host_with_verify_cert_true() {
  echo '{"name": "X", "host": "http://10.0.0.1", "api_key": "k", "verify_cert": true}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "cannot verify cert with http"
}

test_rejects_an_http_host_with_a_sha256_pin_verify_cert() {
  echo '{"name": "X", "host": "http://10.0.0.1", "api_key": "k", "verify_cert": "sha256//tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM="}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "cannot verify cert with http"
}

test_rejects_a_non_boolean_auto_expand_groups() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "auto_expand_groups": "false"}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "auto_expand_groups must be"
}

test_accepts_a_boolean_auto_expand_groups() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "auto_expand_groups": false}' > "$TMP_DIR/site.json"
  local rc=0
  validate_site_json "$TMP_DIR/site.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_a_non_positive_group_max_members() {
  echo '{"name": "X", "host": "https://10.0.0.1", "api_key": "k", "group_max_members": 0}' > "$TMP_DIR/site.json"
  local output rc=0
  output=$(validate_site_json "$TMP_DIR/site.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "group_max_members must be"
}

test_accepts_a_fully_populated_valid_site() {
  cat > "$TMP_DIR/site.json" <<'EOF'
{
  "name": "Test Site",
  "host": "https://10.0.0.1",
  "api_key": "secret",
  "verify_cert": true,
  "unifi_site": "default",
  "group_max_members": 2500,
  "groups": {"firehol_level1": []}
}
EOF
  local rc=0
  validate_site_json "$TMP_DIR/site.json" || rc=$?
  assert_status 0 "$rc"
}

test_logging_validation_is_a_noop_when_file_missing() {
  local rc=0
  validate_logging_json "$TMP_DIR/nope.json" || rc=$?
  assert_status 0 "$rc"
}

test_accepts_the_shipped_logging_example_json() {
  local rc=0
  validate_logging_json "$ROOT_DIR/docs/examples/logging.example.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_a_logging_config_with_a_non_boolean_enabled() {
  echo '{"enabled": "true"}' > "$TMP_DIR/logging.json"
  local output rc=0
  output=$(validate_logging_json "$TMP_DIR/logging.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "enabled must be"
}

test_rejects_a_logging_config_with_a_non_whole_keep_runs() {
  echo '{"keep_runs": 1.5}' > "$TMP_DIR/logging.json"
  local output rc=0
  output=$(validate_logging_json "$TMP_DIR/logging.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "keep_runs must be"
}

test_rejects_a_logging_config_with_a_negative_keep_runs() {
  echo '{"keep_runs": -1}' > "$TMP_DIR/logging.json"
  local output rc=0
  output=$(validate_logging_json "$TMP_DIR/logging.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "keep_runs must be"
}

test_rejects_a_logging_config_with_an_empty_log_dir() {
  echo '{"log_dir": ""}' > "$TMP_DIR/logging.json"
  local output rc=0
  output=$(validate_logging_json "$TMP_DIR/logging.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "log_dir must be"
}

test_accepts_the_shipped_lists_example_json() {
  local rc=0
  validate_lists_json "$ROOT_DIR/docs/examples/lists.outgoing.example.json" || rc=$?
  assert_status 0 "$rc" "outgoing example"
  rc=0
  validate_lists_json "$ROOT_DIR/docs/examples/lists.incoming.example.json" || rc=$?
  assert_status 0 "$rc" "incoming example"
}

test_rejects_a_lists_config_with_malformed_json() {
  echo '{ this is not json' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "not valid JSON"
}

test_rejects_a_lists_config_where_lists_is_not_an_array() {
  echo '{"lists": {}}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "lists must be an array"
}

test_rejects_a_list_entry_missing_required_fields() {
  echo '{"lists": [{"category": "x"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "display_name must be"
  assert_contains "$output" "name_template must be"
  assert_contains "$output" "group_type must be"
  assert_contains "$output" "min_groups must be"
  assert_contains "$output" "url must be"
}

test_rejects_a_list_entry_with_an_invalid_group_type() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "port-group", "min_groups": 1, "url": "https://example.com/x"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "group_type must be"
}

test_rejects_a_list_entry_with_a_non_whole_min_groups() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1.5, "url": "https://example.com/x"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "min_groups must be"
}

test_rejects_a_list_entry_with_a_non_http_url() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "ftp://example.com/x"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "url must be"
}

test_rejects_a_list_entry_with_an_empty_preprocess() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "preprocess": ""}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "preprocess must be"
}

test_accepts_a_valid_list_entry_with_json_path() {
  local jpath rc
  for jpath in "prefixes.ip_prefix" "ipv6_prefixes.ipv6_prefix" "prefixes.ipv4Prefix" "single" "a.b-c.d_e"; do
    printf '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "json_path": "%s"}]}' "$jpath" > "$TMP_DIR/lists.json"
    rc=0
    validate_lists_json "$TMP_DIR/lists.json" || rc=$?
    assert_status 0 "$rc" "json_path=$jpath"
  done
}

test_rejects_a_json_path_with_unsupported_characters() {
  # Anything outside plain dot-separated field names must be rejected -
  # the segments end up spliced into a jq program, so brackets, quotes,
  # pipes, spaces, and empty segments are all forbidden.
  local jpath rc output
  for jpath in "prefixes[].ip" "a..b" "a b" ".leading" "trailing." 'a"b' "a|b"; do
    jq -n --arg p "$jpath" '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "json_path": $p}]}' > "$TMP_DIR/lists.json"
    rc=0
    output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
    assert_status 1 "$rc" "json_path=$jpath"
    assert_contains "$output" "json_path" "json_path=$jpath"
  done
}

test_rejects_a_list_entry_with_an_empty_json_path() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "json_path": ""}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "json_path must be a non-empty string"
}

test_rejects_a_list_entry_with_both_json_path_and_preprocess() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "json_path": "prefixes.ip_prefix", "preprocess": "cat"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "must not set both json_path and preprocess"
}

test_rejects_duplicate_category_values() {
  echo '{"lists": [
    {"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x"},
    {"category": "x", "display_name": "X2", "name_template": "X2", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x2"}
  ]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "must be unique"
}

test_accepts_a_valid_list_entry_with_preprocess() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X %d", "group_type": "ipv6-address-group", "min_groups": 1, "url": "https://example.com/x", "preprocess": "cut -d\" \" -f1"}]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_a_preprocess_with_a_disallowed_command() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "preprocess": "awk NF"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "preprocess"
  assert_contains "$output" "not in the allowed set"
}

test_rejects_a_preprocess_with_shell_metacharacters() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "preprocess": "cut -f1; rm -rf oops"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "preprocess"
  assert_contains "$output" "allowed set"
}

test_rejects_a_name_template_with_multiple_placeholders() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X %d %d", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "at most one %d"
}

test_rejects_a_name_template_with_a_non_d_percent_directive() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X %x", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "name_template"
}

test_rejects_a_name_template_with_unsupported_characters() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X `whoami`", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "unsupported characters"
}

test_rejects_an_oversized_min_groups() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 100, "url": "https://example.com/x"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "min_groups must be 64 or less"
}

test_rejects_a_list_entry_with_a_non_boolean_auto_expand_groups() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "auto_expand_groups": "no"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "auto_expand_groups must be"
}

test_accepts_a_list_entry_with_a_boolean_auto_expand_groups() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "auto_expand_groups": false}]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_a_url_containing_whitespace() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/a b"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "url must not contain"
}

# --- lists[].verify_cert ---------------------------------------------------

test_accepts_a_list_entry_with_no_verify_cert() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x"}]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_accepts_a_list_entry_with_verify_cert_true() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": true}]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_accepts_a_list_entry_with_verify_cert_system() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": "system"}]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_accepts_a_list_entry_with_a_sha256_pin_verify_cert() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": "sha256//tdjz7o5j27MAN6uFM2/pKGMGSbSyBMSiSU1r5qw4JDM="}]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_a_list_entry_with_a_malformed_verify_cert() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": "yes-please"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "verify_cert must be"
}

test_accepts_a_list_entry_using_http_with_verify_cert_false() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "http://internal.example.net/x", "verify_cert": false}]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_a_list_entry_using_http_without_verify_cert_false() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "http://internal.example.net/x"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "cannot verify cert with http"
}

test_rejects_a_list_entry_using_http_with_verify_cert_true() {
  echo '{"lists": [{"category": "x", "display_name": "X", "name_template": "X", "group_type": "address-group", "min_groups": 1, "url": "http://internal.example.net/x", "verify_cert": true}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "cannot verify cert with http"
}

# --- lists[] sharing a url must agree on verify_cert ------------------------
#
# A url shared by more than one category is fetched (and its verify_cert
# applied) only once per run and reused for every other category with
# that same url - two entries disagreeing here would silently apply
# whichever fetches first to both.

test_rejects_two_list_entries_sharing_a_url_with_different_verify_cert() {
  echo '{"lists": [
    {"category": "a", "display_name": "A", "name_template": "A", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": true},
    {"category": "b", "display_name": "B", "name_template": "B", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": false}
  ]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "must all use the same verify_cert"
}

test_accepts_two_list_entries_sharing_a_url_with_the_same_explicit_verify_cert() {
  echo '{"lists": [
    {"category": "a", "display_name": "A", "name_template": "A", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": "system"},
    {"category": "b", "display_name": "B", "name_template": "B", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": "system"}
  ]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_accepts_two_list_entries_sharing_a_url_when_one_omits_verify_cert_and_the_other_is_true() {
  # Absent defaults to true - not a disagreement.
  echo '{"lists": [
    {"category": "a", "display_name": "A", "name_template": "A", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x"},
    {"category": "b", "display_name": "B", "name_template": "B", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": true}
  ]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_accepts_two_list_entries_with_different_urls_and_different_verify_cert() {
  echo '{"lists": [
    {"category": "a", "display_name": "A", "name_template": "A", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/x", "verify_cert": true},
    {"category": "b", "display_name": "B", "name_template": "B", "group_type": "address-group", "min_groups": 1, "url": "https://example.com/y", "verify_cert": false}
  ]}' > "$TMP_DIR/lists.json"
  local rc=0
  validate_lists_json "$TMP_DIR/lists.json" || rc=$?
  assert_status 0 "$rc"
}

test_rejects_a_log_file_prefix_with_glob_characters() {
  echo '{"log_file_prefix": "*"}' > "$TMP_DIR/logging.json"
  local output rc=0
  output=$(validate_logging_json "$TMP_DIR/logging.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "log_file_prefix may only contain"
}

test_rejects_an_oversized_keep_runs() {
  echo '{"keep_runs": 99999}' > "$TMP_DIR/logging.json"
  local output rc=0
  output=$(validate_logging_json "$TMP_DIR/logging.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "keep_runs must be 10000 or less"
}

# --- validate_preprocess_pipeline (used at config AND run time) ---

test_preprocess_pipeline_accepts_the_documented_spamhaus_form() {
  local rc=0
  validate_preprocess_pipeline "cut -d' ' -f1" || rc=$?
  assert_status 0 "$rc"
}

test_preprocess_pipeline_accepts_a_chain_of_allowlisted_filters() {
  local rc=0
  validate_preprocess_pipeline "grep -v badline | head -100 | tr -d ," || rc=$?
  assert_status 0 "$rc"
}

test_preprocess_pipeline_accepts_a_literal_tab_used_to_join_columns() {
  # DShield's block.txt is tab-delimited; "cut -f1,3 | tr '<TAB>' '/'"
  # (a literal tab character, not the two-character "\t") joins the
  # network and prefix-length columns into "ip/prefix". A literal tab
  # falls in [:blank:], so it must be accepted like any other whitespace.
  local rc=0
  validate_preprocess_pipeline "cut -f1,3 | tr '$(printf '\t')' '/'" || rc=$?
  assert_status 0 "$rc"
}

test_preprocess_pipeline_rejects_command_substitution() {
  local reason rc=0
  reason=$(validate_preprocess_pipeline "cat \$(whoami)") || rc=$?
  assert_status 1 "$rc"
  assert_contains "$reason" "allowed set"
}

test_preprocess_pipeline_rejects_backticks_semicolons_and_redirects() {
  local rc=0
  validate_preprocess_pipeline "cat \`id\`" && rc=1 || true
  assert_status 0 "$rc" "backticks should be rejected"

  rc=0
  validate_preprocess_pipeline "cat; id" >/dev/null && rc=1 || true
  assert_status 0 "$rc" "semicolons should be rejected"

  rc=0
  validate_preprocess_pipeline "cut -f1 > /tmp/out" >/dev/null && rc=1 || true
  assert_status 0 "$rc" "redirects should be rejected"
}

test_preprocess_pipeline_rejects_awk_and_sed() {
  local reason rc=0
  reason=$(validate_preprocess_pipeline "awk NF") || rc=$?
  assert_status 1 "$rc"
  assert_contains "$reason" "not in the allowed set"

  rc=0
  validate_preprocess_pipeline "cut -f1 | sed -n 1,10p" >/dev/null || rc=$?
  assert_status 1 "$rc"
}

test_preprocess_pipeline_rejects_an_empty_pipe_segment() {
  local rc=0
  validate_preprocess_pipeline "cut -f1 | | head -1" >/dev/null || rc=$?
  assert_status 1 "$rc"
}

test_preprocess_pipeline_rejects_an_embedded_newline() {
  # A newline would let the character-set grep (which anchors per line) and
  # the first-word allowlist check both pass while smuggling a second,
  # arbitrary command onto the next line that eval would then run. A
  # single-line pipeline is the only valid shape, so a newline (or CR) must
  # be rejected outright.
  local reason rc=0
  reason=$(validate_preprocess_pipeline "$(printf 'cat\ntouch /tmp/pwned')") || rc=$?
  assert_status 1 "$rc"
  assert_contains "$reason" "single line"

  rc=0
  validate_preprocess_pipeline "$(printf 'cat\rtouch /tmp/pwned')" >/dev/null || rc=$?
  assert_status 1 "$rc" "carriage return should be rejected too"
}

test_lists_config_rejects_a_multiline_preprocess() {
  # End-to-end at config-validation time: a lists.json whose preprocess
  # value carries a real newline (via JSON's \n escape) must be rejected,
  # not silently accepted and later eval'd.
  jq -n '{lists: [{category: "x", display_name: "X", name_template: "X",
    group_type: "address-group", min_groups: 1, url: "https://example.com/x",
    preprocess: "cat\ntouch /tmp/pwned"}]}' > "$TMP_DIR/lists.json"
  local output rc=0
  output=$(validate_lists_json "$TMP_DIR/lists.json" 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "preprocess"
}
