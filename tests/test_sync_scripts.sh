#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Runs the real sync_lists.sh and sync_groups.sh against a fake curl placed
# first on PATH, to cover what only shows across whole runs: exit statuses,
# the run lock, and which sites a later run still updates. Everything
# happens in a private copy of the project - no network, no controller.

setup() {
  TMP_DIR="$(mktemp -d)"
  PROJECT="$TMP_DIR/project"
  FAKE="$TMP_DIR/fake"
  mkdir -p "$PROJECT/config/sites" "$FAKE/bin"
  cp "$ROOT_DIR"/*.sh "$PROJECT/"
  cp -R "$ROOT_DIR/lib" "$PROJECT/lib"
  export FAKE GIT_VERIFY_SKIP=1 _PERMISSIONS_CHECKED=1
  export PATH="$FAKE/bin:$PATH"

  # $FAKE/feed and $FAKE/etag are the feed. $FAKE/down names a site whose
  # API calls are refused. Pushes are logged to $FAKE/pushes.
  cat > "$FAKE/bin/curl" <<'EOF'
#!/bin/bash
url="" out="" headers="" method=GET match=""
while [ $# -gt 0 ]; do
  case "$1" in
    http*) url="$1" ;;
    -o) out="$2"; shift ;;
    -D) headers="$2"; shift ;;
    -X) method="$2"; shift ;;
    -H) case "$2" in "If-None-Match: "*) match="${2#If-None-Match: }" ;; esac; shift ;;
  esac
  shift
done
if [ "$url" = "https://feed.example/list" ]; then
  etag=$(cat "$FAKE/etag")
  if [ "$match" = "$etag" ]; then printf 304; exit 0; fi
  cp "$FAKE/feed" "$out"
  printf 'HTTP/1.1 200 OK\r\nETag: %s\r\n\r\n' "$etag" > "$headers"
  printf 200
  exit 0
fi
site="${url#*/api/s/}"; site="${site%%/*}"
[ "$method" = GET ] || body=$(cat)
if [ "$(cat "$FAKE/down" 2>/dev/null)" = "$site" ]; then
  echo '{"meta":{"rc":"error","msg":"api.err.NoPermission"},"data":[]}'
elif [ "$method" = POST ]; then
  echo '{"meta":{"rc":"ok"},"data":[{"_id":"64f000000000000000000abc"}]}'
elif [ "$method" = PUT ]; then
  echo "$site $(jq -r '.group_members | join(",")' <<<"$body")" >> "$FAKE/pushes"
  echo '{"meta":{"rc":"ok"},"data":[]}'
else
  echo '{"meta":{"rc":"ok"},"data":[{"_id":"64f000000000000000000abc","name":"C-1","group_type":"address-group"}]}'
fi
EOF
  chmod 755 "$FAKE/bin/curl"

  _add_site a
  _add_site b
  echo '{"lists": [{"category": "c", "display_name": "C", "name_template": "C-%d", "group_type": "address-group", "min_groups": 1, "url": "https://feed.example/list"}]}' > "$PROJECT/config/lists.json"
  _set_feed 198.51.100.1 '"v1"'
}

teardown() {
  rm -rf "$TMP_DIR"
}

_add_site() {
  echo '{"name": "'"$1"'", "host": "https://10.0.0.1", "api_key": "k", "unifi_site": "'"$1"'", "groups": {}}' \
    > "$PROJECT/config/sites/$1.json"
}

_set_feed() {
  echo "$1" > "$FAKE/feed"
  echo "$2" > "$FAKE/etag"
}

# Runs a project script in the shell under test; sets RUN_RC and RUN_OUTPUT,
# and PUSHES to what this run pushed ("<site> <members>;..." per group).
_run() {
  local script="$1"; shift
  : > "$FAKE/pushes"
  RUN_RC=0
  RUN_OUTPUT=$("${TEST_SHELL:-bash}" "$PROJECT/$script" "$@" 2>&1) || RUN_RC=$?
  PUSHES=$(tr '\n' ';' < "$FAKE/pushes")
}

test_sync_pushes_to_every_site_then_skips_an_unchanged_source() {
  _run sync_lists.sh
  assert_status 0 "$RUN_RC"
  assert_eq "a 198.51.100.1;b 198.51.100.1;" "$PUSHES"
  _run sync_lists.sh
  assert_status 0 "$RUN_RC"
  assert_empty "$PUSHES"
  assert_contains "$RUN_OUTPUT" "unchanged since last check"
}

test_sync_retries_a_failed_push_although_the_source_is_unchanged() {
  _run sync_lists.sh
  _set_feed 203.0.113.9 '"v2"'
  echo b > "$FAKE/down"
  _run sync_lists.sh
  assert_status 1 "$RUN_RC"
  rm "$FAKE/down"
  _run sync_lists.sh
  assert_status 0 "$RUN_RC"
  assert_contains "$PUSHES" "b 203.0.113.9;"
}

test_sync_of_one_site_does_not_hide_the_update_from_the_others() {
  _run sync_lists.sh a
  assert_eq "a 198.51.100.1;" "$PUSHES"
  _run sync_lists.sh
  assert_contains "$PUSHES" "b 198.51.100.1;"
}

test_sync_force_for_one_site_keeps_the_skip_for_content_all_sites_have() {
  _run sync_lists.sh
  _run sync_lists.sh a --force
  assert_eq "a 198.51.100.1;" "$PUSHES"
  _run sync_lists.sh
  assert_empty "$PUSHES"
}

test_sync_with_an_unknown_site_name_fails_without_fetching() {
  _run sync_lists.sh typo
  assert_status 1 "$RUN_RC"
  assert_contains "$RUN_OUTPUT" 'No site named "typo"'
  assert_file_not_exists "$PROJECT/config/.lists_state.json"
}

test_sync_fails_when_a_site_file_is_invalid_but_still_syncs_the_rest() {
  echo '{broken' > "$PROJECT/config/sites/b.json"
  _run sync_lists.sh
  assert_status 1 "$RUN_RC"
  assert_eq "a 198.51.100.1;" "$PUSHES"
  _add_site b
  _run sync_lists.sh
  assert_status 0 "$RUN_RC"
  assert_contains "$PUSHES" "b 198.51.100.1;"
}

test_sync_fails_when_no_site_file_is_valid() {
  echo '{broken' > "$PROJECT/config/sites/a.json"
  : > "$PROJECT/config/sites/b.json"
  _run sync_lists.sh
  assert_status 1 "$RUN_RC"
  assert_contains "$RUN_OUTPUT" "No valid site config"
}

test_sync_groups_registers_matching_groups() {
  _run sync_groups.sh a
  assert_status 0 "$RUN_RC"
  assert_eq "C-1" "$(jq -r '.groups.c[0].group_name' "$PROJECT/config/sites/a.json")"
  assert_status 0 "$([[ -d "$PROJECT/.sync_lists.lock" ]] && echo 1 || echo 0)" "lock released"
}

test_sync_groups_fails_when_the_controller_refuses() {
  echo a > "$FAKE/down"
  _run sync_groups.sh a
  assert_status 1 "$RUN_RC"
  assert_contains "$RUN_OUTPUT" "api.err.NoPermission"
}

test_sync_groups_refuses_to_run_during_a_sync() {
  mkdir "$PROJECT/.sync_lists.lock"
  echo "$$" > "$PROJECT/.sync_lists.lock/pid"
  _run sync_groups.sh a
  assert_status 1 "$RUN_RC"
  assert_eq "{}" "$(jq -c '.groups' "$PROJECT/config/sites/a.json")"
  assert_file_exists "$PROJECT/.sync_lists.lock/pid"
}
