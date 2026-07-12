#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Generic "download a threat/IP list, split it into chunks, and push each
# chunk into a UniFi firewall group" pipeline.
#
# Group registrations for each (site, category) live in that site's own
# config/sites/<name>.json file and are managed automatically:
#   - if more chunks are needed than groups exist, new groups are created
#     via the API and appended to the site's config file.
#   - if fewer chunks are needed than groups exist, the extra groups are
#     emptied (not deleted) so they can be reused later.
#
# The maximum members per group is read per-site from that site's
# "group_max_members" field (default 5000 - see README.md's Configuration
# section for why raising it is not recommended: UniFi Gateways can become
# seriously slow/unstable with much larger address-groups).

_LIST_SYNC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_LIST_SYNC_DIR/shell_compat.sh"
source "$_LIST_SYNC_DIR/ip_sort.sh"
source "$_LIST_SYNC_DIR/cidr_merge.sh"
source "$_LIST_SYNC_DIR/validate.sh"
source "$_LIST_SYNC_DIR/list_state.sh"
# fetch_list below needs _verify_cert_curl_opts/_verify_cert_is_off.
source "$_LIST_SYNC_DIR/unifi_api.sh"

# Some upstream feeds (AWS, GCP) publish their ranges as JSON rather than
# one CIDR per line. The "preprocess" pipeline is deliberately restricted
# to plain text filters (see validate.sh), so it cannot pull fields out of
# JSON - and letting a raw jq filter come from config would defeat the
# point of that allowlist.
#
# Instead, "json_path" in lists.json names WHERE in the JSON document the
# addresses live, as dot-separated field names (e.g. "prefixes.ip_prefix"
# for AWS's ip-ranges.json). Arrays are traversed automatically at every
# level, and non-string leaves are dropped, so one path works whether a
# level is an object, an array of objects, or an array of strings. The
# path is validated against a strict character set (letters, digits,
# underscore, hyphen, dots) both here and at config-validation time, and
# each segment is spliced into the jq program as a quoted literal key -
# no jq syntax can be smuggled in through it.
#
# _json_path_jq_filter <json_path>
# Prints the jq filter for a valid path, or fails (printing nothing) for
# a malformed one. ("jpath" rather than "path" throughout: "path" is a
# tied special in zsh - assigning it would clobber PATH.)
_json_path_jq_filter() {
  local jpath="$1" seg rest filter="" had_dot
  [[ -z "$jpath" ]] && return 1
  # Split on "." without `read -a`, which bash and zsh spell differently,
  # and without `[[ =~ ]]` for the per-segment validation below it used to
  # do in one shot - a case/glob check is what the rest of this loop
  # already uses, and it is what actually behaves the same under bash and
  # zsh (their regex engines have proven not to agree here).
  rest="$jpath"
  while :; do
    if [[ "$rest" == *.* ]]; then
      seg="${rest%%.*}"
      rest="${rest#*.}"
      had_dot=1
    else
      seg="$rest"
      rest=""
      had_dot=0
    fi
    case "$seg" in
      ''|*[!A-Za-z0-9_-]*) return 1 ;;
    esac
    filter+="if type == \"array\" then .[] else . end | .[\"$seg\"]? | "
    [[ "$had_dot" -eq 0 ]] && break
  done
  filter+="if type == \"array\" then .[] else . end | strings"
  echo "$filter"
}

# _validate_extraction_spec <url> <preprocess> <json_path>
# Validates whichever extraction method applies (json_path takes priority
# when both happen to be set - see the mutual-exclusion note on
# fetch_list below) BEFORE any network access is attempted, so a bad
# config entry never costs a download and never reaches eval/jq. Prints a
# specific [WARN] naming url on failure; used by both fetch_list and
# fetch_category_content so this ordering holds for either entry point.
_validate_extraction_spec() {
  local url="$1" preprocess="$2" json_path="$3"
  if [[ -n "$json_path" ]]; then
    if ! _json_path_jq_filter "$json_path" >/dev/null; then
      echo "[WARN] Refusing to sync $url: json_path '$json_path' is not a dot-separated list of field names" >&2
      return 1
    fi
  else
    local reason
    if ! reason=$(validate_preprocess_pipeline "$preprocess"); then
      echo "[WARN] Refusing to sync $url: preprocess pipeline $reason" >&2
      return 1
    fi
  fi
  return 0
}

# _extract_and_normalize <url> <raw_file> <preprocess> <json_path> <out>
# Pulls addresses out of raw_file - via json_path (see _json_path_jq_filter)
# for JSON feeds, or preprocess (a shell pipeline string, e.g.
# "cut -d' ' -f1") for plain-text feeds - then normalizes/dedupes/sorts the
# result (ip_sort) and losslessly merges it into the minimal equivalent set
# of CIDR blocks (cidr_aggregate). ip_sort prints a warning (with samples)
# to stderr for any unparsable lines it had to skip.
#
# json_path and preprocess are mutually exclusive (enforced at config-
# validation time - see validate.sh); when json_path is set, preprocess is
# ignored entirely. Callers MUST call _validate_extraction_spec first -
# this function does not re-validate, so it must never be reached with an
# unvalidated spec.
_extract_and_normalize() {
  local url="$1" raw="$2" preprocess="$3" json_path="$4" out="$5"
  if [[ -n "$json_path" ]]; then
    local filter
    filter=$(_json_path_jq_filter "$json_path") || return 1
    if ! jq -r "$filter" "$raw" 2>/dev/null | ip_sort | cidr_aggregate > "$out"; then
      echo "[WARN] json_path '$json_path' could not extract anything from: $url" >&2
      return 1
    fi
  elif ! eval "$preprocess" < "$raw" | ip_sort | cidr_aggregate > "$out"; then
    echo "[WARN] Preprocess pipeline failed for: $url" >&2
    return 1
  fi
  return 0
}

# fetch_list <url> <out_sorted_file> [preprocess_pipeline] [json_path] \
#            [verify_cert]
# Simple, uncached entry point: downloads url once and extracts/normalizes
# it into out_sorted_file (see _extract_and_normalize). No caching of any
# kind - every call hits the network. This is what sync_lists.sh's own
# once-per-run pipeline (fetch_category_content, below) is built on top of;
# this simpler form is useful directly for anything that just wants one
# list fetched once (and is what most of this file's own tests exercise
# the extraction rules through).
#
# curl hardening: redirects are capped, and an https:// feed can't be
# redirected down to plaintext http. Download size is capped at 100 MB,
# retries 5 times. verify_cert (default "true" - same grammar as a
# site's, see lib/validate.sh) controls certificate verification; a
# [WARN] is printed when it leaves verification off.
fetch_list() {
  local url="$1" out="$2" preprocess="${3:-cat}" json_path="${4:-}"
  local verify_cert="${5:-true}"
  local raw proto_redir

  if ! _validate_extraction_spec "$url" "$preprocess" "$json_path"; then
    return 1
  fi

  case "$url" in
    https://*) proto_redir="=https" ;;
    *)         proto_redir="=https,http" ;;
  esac
  _verify_cert_is_off "$verify_cert" && echo "[WARN] TLS verification is OFF for $url." >&2

  local -a tls_opts=() extra
  while IFS= read -r extra; do
    tls_opts+=("$extra")
  done < <(_verify_cert_curl_opts "$verify_cert")

  raw=$(mktemp)
  if ! curl "$url" -o "$raw" -sfL --connect-timeout 30 --max-time 180 \
       --max-redirs 5 --proto-redir "$proto_redir" --max-filesize 104857600 \
       --retry 5 "${tls_opts[@]}"; then
    echo "[WARN] Unable to get list from: $url" >&2
    rm -f "$raw"
    return 1
  fi

  if ! _extract_and_normalize "$url" "$raw" "$preprocess" "$json_path" "$out"; then
    rm -f "$raw"
    return 1
  fi
  rm -f "$raw"
  return 0
}

# --- fetch_category_content: once-per-run fetch, with skip-if-unchanged ---
#
# The pipeline sync_lists.sh actually drives, once per (run, category) -
# never once per (run, category, site), which is where the old cache_dir
# design on fetch_list used to leave CPU on the table: several sites
# syncing the same category re-ran ip_sort/cidr_aggregate on identical
# input, once per site, every run.
#
# Two levels of "did anything change" are checked, cheapest first:
#   1. HTTP conditional request (Last-Modified/ETag from the last run that
#      actually processed this category, recorded in lib/list_state.sh's
#      state file) - a "304 Not Modified" response means the source itself
#      confirms nothing changed, so extraction never runs at all.
#   2. A cksum of the processed (post ip_sort/cidr_aggregate) output,
#      compared to the last recorded one - catches a source that re-serves
#      with a bumped Last-Modified but an unchanged effective address set
#      (rounds through CIDR aggregation, so cosmetic formatting differences
#      don't count as a change either).
#
# Within one run, a URL shared by more than one category (e.g. AWS's
# ip-ranges.json feeding both an ipv4 and an ipv6 category) is fetched at
# most once - see _category_resolve_raw's in-run memo below - regardless of
# how many categories or sites reference it.
declare -gA _CATEGORY_URL_RAW=()
declare -gA _CATEGORY_URL_UNCHANGED=()
declare -gA _CATEGORY_URL_LM=()
declare -gA _CATEGORY_URL_ETAG=()

# Clears the in-run URL memo. Production code never needs this (one
# process = one run = one fresh set of empty arrays); it exists so tests
# can simulate a brand new run within the same shell without the previous
# simulated run's memo leaking into it.
_category_reset_url_memos() {
  _CATEGORY_URL_RAW=()
  _CATEGORY_URL_UNCHANGED=()
  _CATEGORY_URL_LM=()
  _CATEGORY_URL_ETAG=()
}

# _category_resolve_raw <url> <want_conditional> <last_modified> <etag> \
#                        <raw_tmp_dir> <verify_cert>
# Resolves raw content for url, reusing this run's in-run memo when
# possible instead of hitting the network again. On success, sets
# _RESOLVED_STATUS to "raw" (with _RESOLVED_RAW_FILE/_RESOLVED_LM/
# _RESOLVED_ETAG populated) or "unchanged" (a conditional request
# confirmed no change; the other _RESOLVED_* variables are left empty),
# and returns 0. Returns 1 (nothing set) on a network/fetch failure.
#
# want_conditional selects whether a fresh network fetch (when one is
# needed) sends If-Modified-Since/If-None-Match using last_modified/etag,
# or fetches unconditionally (force, or no usable prior state for this
# category) - only a conditional fetch can ever resolve to "unchanged".
# A prior "unchanged" memo for this url is only reused when the caller
# also wanted a conditional fetch; a caller that must have real content
# (want_conditional=0) instead performs one real fetch and upgrades the
# memo, so any later category sharing the url reuses that instead of
# hitting the network a third time. verify_cert is only consulted when a
# network fetch actually happens - see _list_state_fetch.
_category_resolve_raw() {
  local url="$1" want_conditional="$2" lm="$3" etag="$4" raw_tmp_dir="$5" verify_cert="$6"
  _RESOLVED_STATUS=""
  _RESOLVED_RAW_FILE=""
  _RESOLVED_LM=""
  _RESOLVED_ETAG=""

  if [[ -n "${_CATEGORY_URL_RAW[$url]:-}" ]]; then
    _RESOLVED_STATUS="raw"
    _RESOLVED_RAW_FILE="${_CATEGORY_URL_RAW[$url]}"
    _RESOLVED_LM="${_CATEGORY_URL_LM[$url]:-}"
    _RESOLVED_ETAG="${_CATEGORY_URL_ETAG[$url]:-}"
    return 0
  fi

  if [[ "$want_conditional" == "1" && "${_CATEGORY_URL_UNCHANGED[$url]:-}" == "1" ]]; then
    _RESOLVED_STATUS="unchanged"
    return 0
  fi

  local tmp headers http_code fetch_rc
  mkdir -p "$raw_tmp_dir" 2>/dev/null
  tmp=$(mktemp "$raw_tmp_dir/raw_XXXXXX")
  headers=$(mktemp)

  # "http_code"/"fetch_rc" rather than "status": "status" is a read-only
  # special in zsh. The ${arr[@]+...} spelling expands to nothing when the
  # array is empty - bash before 4.4 treats
  # a plain "${arr[@]}" of an empty array as an unbound-variable error under
  # set -u.
  local -a cond_args=()
  if [[ "$want_conditional" == "1" ]]; then
    [[ -n "$lm" ]] && cond_args+=(-z "$lm")
    [[ -n "$etag" ]] && cond_args+=(-H "If-None-Match: $etag")
  fi

  http_code=$(_list_state_fetch "$url" "$tmp" "$headers" "$verify_cert" ${cond_args[@]+"${cond_args[@]}"})
  fetch_rc=$?
  if (( fetch_rc != 0 )); then
    rm -f "$tmp" "$headers"
    return 1
  fi

  if [[ "$http_code" == "304" ]]; then
    rm -f "$tmp" "$headers"
    _RESOLVED_STATUS="unchanged"
    _CATEGORY_URL_UNCHANGED[$url]=1
    return 0
  fi

  if [[ ! -f "$tmp" ]]; then
    rm -f "$headers"
    return 1
  fi

  _CATEGORY_URL_LM[$url]=$(_list_state_header_value "last-modified" "$headers")
  _CATEGORY_URL_ETAG[$url]=$(_list_state_header_value "etag" "$headers")
  rm -f "$headers"

  _CATEGORY_URL_RAW[$url]="$tmp"
  _RESOLVED_STATUS="raw"
  _RESOLVED_RAW_FILE="$tmp"
  _RESOLVED_LM="${_CATEGORY_URL_LM[$url]}"
  _RESOLVED_ETAG="${_CATEGORY_URL_ETAG[$url]}"
  return 0
}

# fetch_category_content <category> <url> <preprocess> <json_path> \
#                         <state_file> <force> <out_file> [raw_tmp_dir] \
#                         [verify_cert]
# Returns:
#   0 ("changed")   - out_file holds fresh processed content; push it.
#   2 ("unchanged") - nothing to push this run; out_file is not written.
#   1 ("failure")   - network or extraction error; out_file is not written.
#     No stale-copy fallback: unlike the old cache, no prior content is
#     ever kept around to fall back to, so a fetch failure always means
#     "leave this category's existing groups untouched this run" - the
#     same outcome as any other fetch failure already had.
#
# force=1 bypasses both the conditional request and the content-hash
# comparison - always fetches unconditionally and always reports "changed"
# on success - but the resulting state (last_modified/etag/content_hash)
# is still recorded, so the next non-forced run resumes the normal skip
# logic from there.
#
# verify_cert (default "true" - same grammar as a site's, see
# lib/validate.sh) is only consulted when a network fetch actually
# happens - a category resolved from this run's in-run memo or a "304 Not
# Modified" response never touches curl at all, so there is nothing for
# it to apply to.
fetch_category_content() {
  local category="$1" url="$2" preprocess="$3" json_path="$4"
  local state_file="$5" force="$6" out_file="$7" raw_tmp_dir="${8:-.}"
  local verify_cert="${9:-true}"

  if ! _validate_extraction_spec "$url" "$preprocess" "$json_path"; then
    return 1
  fi

  local state entry usable_entry=0
  local stored_lm="" stored_etag="" stored_hash=""

  state=$(_list_state_read "$state_file")
  entry=$(jq -c --arg c "$category" '.[$c] // empty' <<<"$state")

  if [[ -n "$entry" && "$force" != "1" ]]; then
    local stored_url stored_preprocess stored_json_path
    stored_url=$(jq -r '.url' <<<"$entry")
    stored_preprocess=$(jq -r '.preprocess' <<<"$entry")
    stored_json_path=$(jq -r '.json_path' <<<"$entry")
    if [[ "$stored_url" == "$url" && "$stored_preprocess" == "$preprocess" \
          && "$stored_json_path" == "$json_path" ]]; then
      usable_entry=1
      stored_lm=$(_list_state_strip_cr "$(jq -r '.last_modified // empty' <<<"$entry")")
      stored_etag=$(_list_state_strip_cr "$(jq -r '.etag // empty' <<<"$entry")")
      stored_hash=$(_list_state_strip_cr "$(jq -r '.content_hash // empty' <<<"$entry")")
    fi
  fi

  local want_conditional=0
  [[ "$usable_entry" == "1" ]] && want_conditional=1

  if ! _category_resolve_raw "$url" "$want_conditional" "$stored_lm" "$stored_etag" "$raw_tmp_dir" "$verify_cert"; then
    echo "[WARN] Unable to get list from: $url" >&2
    return 1
  fi

  if [[ "$_RESOLVED_STATUS" == "unchanged" ]]; then
    return 2
  fi

  if ! _extract_and_normalize "$url" "$_RESOLVED_RAW_FILE" "$preprocess" "$json_path" "$out_file"; then
    return 1
  fi
  chmod 444 "$out_file" 2>/dev/null || true

  local new_hash
  new_hash=$(cksum < "$out_file")

  if [[ "$force" != "1" && "$usable_entry" == "1" && "$new_hash" == "$stored_hash" ]]; then
    list_state_set_entry "$state_file" "$category" "$url" "$preprocess" "$json_path" \
      "$_RESOLVED_LM" "$_RESOLVED_ETAG" "$stored_hash"
    return 2
  fi

  list_state_set_entry "$state_file" "$category" "$url" "$preprocess" "$json_path" \
    "$_RESOLVED_LM" "$_RESOLVED_ETAG" "$new_hash"
  return 0
}

# _parse_sync_args <args...>
# Parses sync_lists.sh's command line: an optional site name and an
# optional --force flag, either order. On success sets _PARSED_SITE_NAME
# and _PARSED_FORCE ("0"/"1") and returns 0. On an unknown flag or more
# than one positional argument, prints a [ERROR] message and returns 1.
_parse_sync_args() {
  local site_name="" force=0 arg
  for arg in "$@"; do
    case "$arg" in
      --force)
        force=1
        ;;
      -*)
        echo "[ERROR] Unknown option: $arg" >&2
        return 1
        ;;
      *)
        if [[ -n "$site_name" ]]; then
          echo "[ERROR] Unexpected extra argument: $arg" >&2
          return 1
        fi
        site_name="$arg"
        ;;
    esac
  done
  _PARSED_SITE_NAME="$site_name"
  _PARSED_FORCE="$force"
  return 0
}

# Builds the name for the n-th auto-created group from a template. If the
# template contains a %d (e.g. "Firehol Level 2-%d" or "Phishing Database
# %d"), the number is substituted in exactly that spot. If it doesn't (e.g.
# "Cloudflare IPv4", for a category that's expected to stay a single group),
# the template is used as-is for the first group, only falling back to
# appending " N" if more than one group ever ends up being needed.
_group_name_from_template() {
  local name_template="$1" n="$2"
  if [[ "$name_template" == *%d* || "$name_template" == *%s* ]]; then
    # "--" so a template that begins with "-" (allowed by validation) is
    # never mistaken for a printf option.
    printf -- "${name_template}\n" "$n"
  elif (( n > 1 )); then
    echo "$name_template $n"
  else
    echo "$name_template"
  fi
}

# ensure_min_groups <site_json> <category> <name_template> <group_type> <target_count>
# Ensures at least target_count groups are registered for this category,
# creating new ones (named per _group_name_from_template) and persisting
# them as needed.
ensure_min_groups() {
  local site_json="$1" category="$2" name_template="$3" group_type="$4" target="$5"
  local current n gname gid

  current=$(get_category_groups "$site_json" "$category" | jq 'length')

  n=$current
  while (( n < target )); do
    n=$((n + 1))
    gname=$(_group_name_from_template "$name_template" "$n")
    echo "  -> Creating firewall group '$gname'"
    gid=$(unifi_create_firewall_group "$site_json" "$gname" "$group_type") || return 1
    append_group "$site_json" "$category" "$gid" "$gname" "$group_type"
  done
}

# effective_auto_expand_groups <site_json> <list_auto_expand>
# Resolves whether this category is allowed to grow past its existing
# groups: both the site's own "auto_expand_groups" (see
# site_auto_expand_groups, default false) AND this category's own
# "auto_expand_groups" from config/lists.json (list_auto_expand - "true" or
# "false"/"", default false when the category doesn't set one) must be
# true. Deliberately an AND rather than one overriding the other - growth
# being enabled can then never depend on missing just one of the two
# flags, which is what makes it predictable. Prints "true" or "false".
effective_auto_expand_groups() {
  local site_json="$1" list_auto_expand="$2"
  if [[ "$(site_auto_expand_groups "$site_json")" == "true" && "$list_auto_expand" == "true" ]]; then
    echo "true"
  else
    echo "false"
  fi
}

# sync_list_category <site_json> <category> <name_template> <group_type> \
#                     <min_groups> <processed_file> [list_auto_expand]
# Chunks the already-fetched-and-normalized processed_file (see
# fetch_category_content above - this no longer fetches anything itself)
# and pushes each chunk into this site's firewall groups for category,
# creating/emptying groups as needed.
#
# Growing past min_groups to fit however many chunks the source currently
# needs requires the site's own "auto_expand_groups" AND this category's
# own "auto_expand_groups" from config/lists.json to both be true (see
# effective_auto_expand_groups/site_auto_expand_groups - both default to
# false, so growth is opt-in on both ends). Once a category already has at
# least one group registered, anything less than that caps this run at
# whatever group count already exists (never below min_groups) instead of
# creating more, and any entries past that capacity are dropped (with a
# [WARN] naming the count) rather than pushed anywhere. This never applies
# to a category's very first sync (no groups registered yet) - the initial
# min_groups/num_parts provisioning always happens regardless of this
# setting.
sync_list_category() {
  local site_json="$1" category="$2" name_template="$3"
  local group_type="$4" min_groups="$5" processed_file="$6"
  local list_auto_expand="${7:-}"

  local group_max_members
  group_max_members=$(site_group_max_members "$site_json")

  if [[ ! -f "$processed_file" ]]; then
    echo "[WARN] No processed content available for '$category'; leaving existing groups untouched." >&2
    return 1
  fi

  local total_lines
  total_lines=$(wc -l < "$processed_file")

  # A source that suddenly serves an empty (or entirely unparsable) payload
  # is far more likely to be broken, truncated, or intercepted (e.g. a
  # captive portal) than to have legitimately dropped to zero entries.
  # Emptying every group for this category on such a response would
  # effectively disable the user's blocklist rules, so skip instead and
  # keep whatever the groups currently hold.
  if (( total_lines == 0 )); then
    echo "[WARN] '$category' yielded no valid entries after filtering; leaving existing groups for '$category' untouched." >&2
    return 1
  fi

  local existing_count
  existing_count=$(get_category_groups "$site_json" "$category" | jq 'length')

  local raw_num_parts=$(( (total_lines + group_max_members - 1) / group_max_members ))
  local raw_target=$min_groups
  (( raw_num_parts > raw_target )) && raw_target=$raw_num_parts

  local workdir
  workdir=$(mktemp -d)

  local target=$raw_target
  if (( existing_count > 0 )); then
    local effective_auto_expand
    effective_auto_expand=$(effective_auto_expand_groups "$site_json" "$list_auto_expand")
    if [[ "$effective_auto_expand" != "true" ]]; then
      local capped_target=$min_groups
      (( existing_count > capped_target )) && capped_target=$existing_count
      if (( raw_target > capped_target )); then
        local max_lines=$(( capped_target * group_max_members ))
        if (( max_lines < total_lines )); then
          echo "[WARN] '$category' needs more than its existing $existing_count group(s) to fit ($raw_num_parts needed) but auto-expansion is disabled for it (needs auto_expand_groups: true at both the site and list level); dropping $(( total_lines - max_lines )) entries beyond the existing capacity ($max_lines)." >&2
          local truncated="$workdir/capped.list"
          head -n "$max_lines" "$processed_file" > "$truncated"
          processed_file="$truncated"
          total_lines=$max_lines
        fi
        target=$capped_target
      fi
    fi
  fi

  local parts=()
  # Chunk via awk rather than `split`: GNU split's -d/--additional-suffix
  # flags (needed for the zero-padded chunk_0000.part naming the loop
  # below expects) aren't supported by the BSD split shipped on macOS, and
  # there's no flag-only spelling that works on both.
  awk -v n="$group_max_members" -v dir="$workdir" '
    (NR - 1) % n == 0 { close(outfile); outfile = sprintf("%s/chunk_%04d.part", dir, (NR - 1) / n) }
    { print > outfile }
  ' "$processed_file"
  parts=("$workdir"/chunk_*.part)
  local p
  for p in "${parts[@]}"; do
    [[ -f "$p" ]] && { chmod 444 "$p" 2>/dev/null || true; }
  done
  local num_parts=${#parts[@]}

  if ! ensure_min_groups "$site_json" "$category" "$name_template" "$group_type" "$target"; then
    echo "[ERROR] Could not provision enough groups for $category, aborting this list." >&2
    rm -rf "$workdir"
    return 1
  fi

  # ensure_min_groups may have just persisted newly created groups to this
  # site's file - re-read it so get_category_groups below sees them, rather
  # than the now-stale in-memory site_json captured at the top of this
  # function (which would otherwise make brand-new groups appear empty:
  # created on the controller, but never actually pushed any members).
  local site_file
  site_file=$(jq -r '._file' <<<"$site_json")
  site_json=$(jq -c --arg f "$site_file" '. + {_file: $f}' "$site_file")

  local groups_json group_count
  groups_json=$(get_category_groups "$site_json" "$category")
  group_count=$(jq 'length' <<<"$groups_json")

  local i gid gname gtype part_file member_count push_failures=0
  for (( i = 0; i < group_count; i++ )); do
    gid=$(jq -r ".[$i].group_id" <<<"$groups_json")
    gname=$(jq -r ".[$i].group_name" <<<"$groups_json")
    gtype=$(jq -r ".[$i].group_type" <<<"$groups_json")

    if (( i < num_parts )); then
      part_file="$workdir/chunk_$(printf '%04d' "$i").part"
      member_count=$(wc -l < "$part_file")
    else
      part_file="/dev/null"
      member_count=0
    fi

    echo "  -> $gname: $member_count entries"
    # Every group is still attempted even after a failure (a transient
    # problem on one group shouldn't stop the rest from getting pushed),
    # but the failure itself must not be lost: sync_lists.sh's own exit
    # status - what a cron job checks to notice a bad run - depends on
    # this function's return value.
    unifi_replace_firewall_group "$site_json" "$gid" "$gname" "$gtype" "$part_file" \
      || push_failures=$((push_failures + 1))
  done

  rm -rf "$workdir"
  (( push_failures == 0 ))
}
