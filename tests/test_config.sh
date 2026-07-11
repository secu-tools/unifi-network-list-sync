#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/config.sh - per-site config file access.

source "$ROOT_DIR/lib/config.sh"

setup() {
  SITES_DIR="$(mktemp -d)"

  cat > "$SITES_DIR/alpha.json" <<'EOF'
{
  "name": "Alpha",
  "host": "https://10.0.0.1",
  "api_key": "alpha-key",
  "verify_cert": false,
  "groups": {"firehol_level1": [{"group_id": "0123456789abcdef01234567", "group_name": "Firehol Level 1-1", "group_type": "address-group"}]}
}
EOF

  cat > "$SITES_DIR/beta.json" <<'EOF'
{
  "name": "Beta",
  "host": "https://10.0.0.2",
  "api_key": "beta-key",
  "group_max_members": 250,
  "groups": {}
}
EOF

  cp "$ROOT_DIR/docs/examples/site.example.json" "$SITES_DIR/zzz.example.json"
}

teardown() {
  rm -rf "$SITES_DIR"
}

test_list_sites_enumerates_only_real_files_in_filename_order() {
  local output
  output=$(list_sites "$SITES_DIR" | jq -r '.name')
  local -a lines
  mapfile -t lines <<<"$output"
  assert_eq "2" "${#lines[@]}" "site count"
  assert_eq "Alpha" "${lines[0]}"
  assert_eq "Beta" "${lines[1]}"
}

test_get_site_with_no_name_returns_the_first_site() {
  local output
  output=$(get_site "$SITES_DIR" "" | jq -r '.name')
  assert_eq "Alpha" "$output"
}

test_get_site_by_name_returns_the_matching_site() {
  local output
  output=$(get_site "$SITES_DIR" "Beta" | jq -r '.name')
  assert_eq "Beta" "$output"
}

test_get_site_file_field_round_trips_to_the_right_file() {
  local site file name
  site=$(get_site "$SITES_DIR" "Beta")
  file=$(jq -r '._file' <<<"$site")
  name=$(jq -r '.name' "$file")
  assert_eq "Beta" "$name"
}

test_get_site_returns_nothing_for_an_unknown_name() {
  local output
  output=$(get_site "$SITES_DIR" "Nope")
  assert_empty "$output"
}

test_get_category_groups_returns_registered_groups() {
  local site output
  site=$(get_site "$SITES_DIR" "Alpha")
  output=$(get_category_groups "$site" firehol_level1 | jq 'length')
  assert_eq "1" "$output"
}

test_get_category_groups_returns_empty_array_for_unknown_category() {
  local site output
  site=$(get_site "$SITES_DIR" "Alpha")
  output=$(get_category_groups "$site" no_such_category | jq -c '.')
  assert_eq "[]" "$output"
}

test_site_group_max_members_defaults_to_5000() {
  local site output
  site=$(get_site "$SITES_DIR" "Alpha")
  output=$(site_group_max_members "$site")
  assert_eq "5000" "$output"
}

test_site_group_max_members_reads_a_per_site_override() {
  local site output
  site=$(get_site "$SITES_DIR" "Beta")
  output=$(site_group_max_members "$site")
  assert_eq "250" "$output"
}

test_site_auto_expand_groups_defaults_to_false() {
  local site output
  site=$(get_site "$SITES_DIR" "Alpha")
  output=$(site_auto_expand_groups "$site")
  assert_eq "false" "$output"
}

test_site_auto_expand_groups_reads_a_per_site_override() {
  echo '{"name": "Gamma", "host": "https://10.0.0.3", "api_key": "k", "auto_expand_groups": true, "groups": {}}' > "$SITES_DIR/gamma.json"
  local site output
  site=$(get_site "$SITES_DIR" "Gamma")
  output=$(site_auto_expand_groups "$site")
  assert_eq "true" "$output"
}

test_append_group_persists_to_the_sites_own_file() {
  local site
  site=$(get_site "$SITES_DIR" "Beta")
  append_group "$site" cloudflare_ipv4 gid123 "Cloudflare IPv4" address-group
  local output
  output=$(jq -c '.groups.cloudflare_ipv4' "$SITES_DIR/beta.json")
  assert_eq '[{"group_id":"gid123","group_name":"Cloudflare IPv4","group_type":"address-group"}]' "$output"
}

test_set_category_groups_overwrites_an_existing_registration() {
  local site
  site=$(get_site "$SITES_DIR" "Alpha")
  set_category_groups "$site" firehol_level1 \
    '[{"group_id":"aaaaaaaaaaaaaaaaaaaaaaaa","group_name":"Firehol Level 1-1","group_type":"address-group"},{"group_id":"bbbbbbbbbbbbbbbbbbbbbbbb","group_name":"Firehol Level 1-2","group_type":"address-group"}]'
  local output
  output=$(jq -c '.groups.firehol_level1' "$SITES_DIR/alpha.json")
  assert_eq '[{"group_id":"aaaaaaaaaaaaaaaaaaaaaaaa","group_name":"Firehol Level 1-1","group_type":"address-group"},{"group_id":"bbbbbbbbbbbbbbbbbbbbbbbb","group_name":"Firehol Level 1-2","group_type":"address-group"}]' "$output"
}

test_set_category_groups_creates_a_new_category_from_scratch() {
  local site
  site=$(get_site "$SITES_DIR" "Beta")
  set_category_groups "$site" cloudflare_ipv4 '[{"group_id":"cccccccccccccccccccccccc","group_name":"Cloudflare IPv4","group_type":"address-group"}]'
  local output
  output=$(jq '.groups.cloudflare_ipv4 | length' "$SITES_DIR/beta.json")
  assert_eq "1" "$output"
}

test_set_category_groups_can_clear_a_category_with_an_empty_array() {
  local site
  site=$(get_site "$SITES_DIR" "Alpha")
  set_category_groups "$site" firehol_level1 '[]'
  local output
  output=$(jq -c '.groups.firehol_level1' "$SITES_DIR/alpha.json")
  assert_eq '[]' "$output"
}

test_set_site_field_persists_to_the_sites_own_file() {
  local site
  site=$(get_site "$SITES_DIR" "Alpha")
  set_site_field "$site" unifi_site default
  local output
  output=$(jq -r '.unifi_site' "$SITES_DIR/alpha.json")
  assert_eq "default" "$output"
}

test_resolve_site_is_a_noop_when_unifi_site_already_set() {
  local site
  site=$(get_site "$SITES_DIR" "Alpha")
  set_site_field "$site" unifi_site already-set >/dev/null
  site=$(get_site "$SITES_DIR" "Alpha")
  local output
  output=$(resolve_site "$site" | jq -r '.unifi_site')
  assert_eq "already-set" "$output"
}

# resolve_site's cert-unverified [WARN] (see _unifi_warn_if_cert_unverified
# in lib/unifi_api.sh) fires on every call, independent of the
# unifi_site-already-set fast path above - both of these use a site whose
# unifi_site is already set, purely so resolve_site never has to make a
# real network call to resolve it, keeping these tests fast/offline.
# openssl is stubbed the same way lib/unifi_api.sh's own tests stub it, so
# the [WARN]'s "here is the current pin" lookup never touches the network
# either.
_stub_openssl_no_connection() {
  openssl() {
    case "$1" in
      s_client) : ;;
      x509|pkey|dgst|base64) cat >/dev/null ;;
      *) command openssl "$@" ;;
    esac
  }
}

test_resolve_site_warns_on_stderr_when_verify_cert_is_false() {
  local site stderr_out
  site=$(get_site "$SITES_DIR" "Alpha")
  set_site_field "$site" unifi_site already-set >/dev/null
  site=$(get_site "$SITES_DIR" "Alpha")
  _stub_openssl_no_connection
  stderr_out=$(resolve_site "$site" 2>&1 >/dev/null)
  unset -f openssl
  assert_contains "$stderr_out" "verification is OFF"
  assert_contains "$stderr_out" "10.0.0.1"
}

test_resolve_site_does_not_warn_when_verify_cert_is_absent() {
  # verify_cert now defaults to true (normal CA verification) when the
  # field is absent entirely - was false ("no verification") until this
  # change.
  echo '{"name": "Epsilon", "host": "https://10.0.0.5", "api_key": "k", "unifi_site": "already-set", "groups": {}}' > "$SITES_DIR/epsilon.json"
  local site stderr_out
  site=$(get_site "$SITES_DIR" "Epsilon")
  stderr_out=$(resolve_site "$site" 2>&1 >/dev/null)
  assert_empty "$stderr_out"
}

test_resolve_site_does_not_warn_when_verify_cert_is_system() {
  echo '{"name": "Gamma", "host": "https://10.0.0.3", "api_key": "k", "verify_cert": "system", "unifi_site": "already-set", "groups": {}}' > "$SITES_DIR/gamma.json"
  local site stderr_out
  site=$(get_site "$SITES_DIR" "Gamma")
  stderr_out=$(resolve_site "$site" 2>&1 >/dev/null)
  assert_empty "$stderr_out"
}

test_resolve_site_does_not_warn_when_verify_cert_is_a_pin() {
  echo '{"name": "Delta", "host": "https://10.0.0.4", "api_key": "k", "verify_cert": "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "unifi_site": "already-set", "groups": {}}' > "$SITES_DIR/delta.json"
  # Pin mode also runs _unifi_check_pin_cert_validity (see the tests
  # below) - stubbed here to a silent pass so this test is only about the
  # [WARN] (which stays silent for pin mode) and never touches the
  # network either.
  _unifi_check_pin_cert_validity() { return 0; }
  local site stderr_out
  site=$(get_site "$SITES_DIR" "Delta")
  stderr_out=$(resolve_site "$site" 2>&1 >/dev/null)
  unset -f _unifi_check_pin_cert_validity
  assert_empty "$stderr_out"
}

test_resolve_site_fails_when_a_pins_certificate_is_not_currently_valid() {
  echo '{"name": "Delta", "host": "https://10.0.0.4", "api_key": "k", "verify_cert": "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "unifi_site": "already-set", "groups": {}}' > "$SITES_DIR/delta.json"
  _unifi_check_pin_cert_validity() { echo "[ERROR] fake expired" >&2; return 1; }
  local site output rc=0
  site=$(get_site "$SITES_DIR" "Delta")
  output=$(resolve_site "$site" 2>&1) || rc=$?
  unset -f _unifi_check_pin_cert_validity
  assert_status 1 "$rc"
  assert_contains "$output" "fake expired"
}

test_resolve_site_never_checks_cert_validity_for_non_pin_modes() {
  # _unifi_check_pin_cert_validity is pin-mode-only overhead (a live
  # network probe) - it must not run at all for true/"system"/false, only
  # for a sha256// pin.
  echo '{"name": "Gamma", "host": "https://10.0.0.3", "api_key": "k", "verify_cert": "system", "unifi_site": "already-set", "groups": {}}' > "$SITES_DIR/gamma.json"
  _unifi_check_pin_cert_validity() { echo "should not have been called" >&2; return 1; }
  local site output rc=0
  site=$(get_site "$SITES_DIR" "Gamma")
  output=$(resolve_site "$site" 2>&1 >/dev/null) || rc=$?
  unset -f _unifi_check_pin_cert_validity
  assert_status 0 "$rc"
  assert_not_contains "$output" "should not have been called"
}

test_config_require_sites_dir_exits_when_no_site_files_exist() {
  local empty_dir output rc=0
  empty_dir=$(mktemp -d)
  output=$( (config_require_sites_dir "$empty_dir") 2>&1) || rc=$?
  rm -rf "$empty_dir"
  assert_status 1 "$rc"
  assert_contains "$output" "No site config files found"
}

test_config_require_sites_dir_passes_when_a_real_site_file_exists() {
  local rc=0
  (config_require_sites_dir "$SITES_DIR") || rc=$?
  assert_status 0 "$rc"
}

test_config_require_lists_file_exits_when_file_missing() {
  local missing output rc=0
  missing="$SITES_DIR/does-not-exist-lists.json"
  output=$( (config_require_lists_file "$missing") 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "No lists config file found"
}

test_config_require_lists_file_exits_when_file_is_invalid() {
  local bad_file output rc=0
  bad_file="$SITES_DIR/bad-lists.json"
  echo '{"lists": {}}' > "$bad_file"
  output=$( (config_require_lists_file "$bad_file") 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "must be an array"
}

test_config_require_lists_file_passes_for_the_shipped_lists_example_json() {
  # config/lists.json is real, per-installation data (gitignored - see
  # .gitignore) and never exists on a fresh checkout, so this exercises the
  # same code path against the tracked example files instead.
  local rc=0
  (config_require_lists_file "$ROOT_DIR/docs/examples/lists.outgoing.example.json") || rc=$?
  assert_status 0 "$rc" "outgoing example"
  rc=0
  (config_require_lists_file "$ROOT_DIR/docs/examples/lists.incoming.example.json") || rc=$?
  assert_status 0 "$rc" "incoming example"
}

test_an_invalid_site_file_is_skipped_with_a_warning_not_fatal() {
  echo '{"name": "Broken"}' > "$SITES_DIR/broken.json"
  local output
  output=$(list_sites "$SITES_DIR" 2>/dev/null | jq -r '.name')
  assert_contains "$output" "Alpha"
  assert_contains "$output" "Beta"
  assert_not_contains "$output" "Broken"
}
