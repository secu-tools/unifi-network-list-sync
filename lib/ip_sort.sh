#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Pure awk replacement for the old Python ipSort.py - no python dependency.
#
# Reads addresses/CIDRs (one per line) from stdin, and prints them
# normalized, deduped, and sorted (IPv4 before IPv6, numeric order) to
# stdout. Blank and comment ("#..." or ";..." - both are used as the
# comment marker across real-world blocklists, e.g. FireHOL uses "#" while
# Spamhaus's DROP/DROPv6 header and footer lines use ";") are silently
# dropped. Any other
# line that isn't a parsable IPv4/IPv6 address or CIDR is skipped and
# reported in a summary warning on stderr (with a handful of sample lines),
# so a malformed upstream blocklist is visible instead of silently losing
# entries. Host bits are masked off (e.g. "10.1.2.3/24" -> "10.1.2.0/24"),
# matching the previous tool's strict=False network normalization.
#
# Note: IPv6 addresses are printed in fully-expanded form (e.g.
# "2001:0db8:0000:0000:0000:0000:0000:0001") rather than RFC 5952 "::"
# compressed form. This is functionally identical for UniFi/netfilter
# purposes, just less compact to look at.

_IP_SORT_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_IP_SORT_LIB_DIR/shell_compat.sh"

ip_sort() {
  awk '
  function hex2dec(h,    i, n, c, val, d) {
    h = tolower(h); val = 0; n = length(h)
    for (i = 1; i <= n; i++) {
      c = substr(h, i, 1)
      d = index("0123456789abcdef", c) - 1
      val = val * 16 + d
    }
    return val
  }
  function dec2hex4(v,    hexdigits, out, i, d) {
    hexdigits = "0123456789abcdef"; out = ""
    for (i = 0; i < 4; i++) {
      d = v % 16
      out = substr(hexdigits, d + 1, 1) out
      v = int(v / 16)
    }
    return out
  }
  function is_ipv4(ip,    parts, n, i, p) {
    n = split(ip, parts, ".")
    if (n != 4) return 0
    for (i = 1; i <= 4; i++) {
      p = parts[i]
      if (p !~ /^[0-9]+$/) return 0
      if (length(p) > 3) return 0
      if (length(p) > 1 && substr(p, 1, 1) == "0") return 0
      if (p + 0 > 255) return 0
    }
    return 1
  }
  # Expands "::" compression and validates syntax. Returns 8
  # space-separated decimal group values, or "" if invalid.
  function expand_ipv6(ip,    pos, left, right, lp, rp, leftn, rightn, missing, i, n, groups, g, out) {
    if (index(ip, ":::") > 0) return ""
    pos = index(ip, "::")
    if (pos > 0) {
      if (index(substr(ip, pos + 2), "::") > 0) return ""
      left = substr(ip, 1, pos - 1)
      right = substr(ip, pos + 2)
      leftn = (left == "") ? 0 : split(left, lp, ":")
      rightn = (right == "") ? 0 : split(right, rp, ":")
      missing = 8 - leftn - rightn
      if (missing < 0) return ""
      n = 0
      for (i = 1; i <= leftn; i++) groups[++n] = lp[i]
      for (i = 1; i <= missing; i++) groups[++n] = "0"
      for (i = 1; i <= rightn; i++) groups[++n] = rp[i]
    } else {
      n = split(ip, groups, ":")
    }
    if (n != 8) return ""
    out = ""
    for (i = 1; i <= 8; i++) {
      g = groups[i]
      if (g !~ /^[0-9a-fA-F]+$/) return ""
      if (length(g) > 4) return ""
      out = out (i > 1 ? " " : "") hex2dec(g)
    }
    return out
  }
  # Sample lines echoed back in the warning come from an untrusted remote
  # feed, so anything non-printable (e.g. terminal escape sequences that
  # could restyle/spoof log output) is replaced with "?" and long lines
  # are truncated before the sample is stored.
  function mark_invalid(orig) {
    gsub(/[^ -~\t]/, "?", orig)
    if (length(orig) > 200) orig = substr(orig, 1, 200) "..."
    invalid_count++
    if (invalid_count <= 20) invalid_samples[invalid_count] = NR ": " orig
  }
  {
    line = $0
    orig = $0
    gsub(/\r$/, "", line)
    gsub(/^[ \t]+|[ \t]+$/, "", line)
    if (line == "" || line ~ /^[#;]/) next

    slash = index(line, "/")
    if (slash > 0) {
      ip = substr(line, 1, slash - 1)
      prefix = substr(line, slash + 1)
      if (prefix !~ /^[0-9]+$/) { mark_invalid(orig); next }
      prefix = prefix + 0
      explicit_prefix = 1
    } else {
      ip = line
      explicit_prefix = 0
    }

    if (is_ipv4(ip)) {
      if (!explicit_prefix) prefix = 32
      if (prefix > 32) { mark_invalid(orig); next }
      split(ip, o, ".")
      ipnum = o[1] * 16777216 + o[2] * 65536 + o[3] * 256 + o[4]
      hostbits = 32 - prefix
      divisor = 2 ^ hostbits
      netnum = int(ipnum / divisor) * divisor
      n1 = int(netnum / 16777216) % 256
      n2 = int(netnum / 65536) % 256
      n3 = int(netnum / 256) % 256
      n4v = netnum % 256
      addr = n1 "." n2 "." n3 "." n4v
      outline = (prefix == 32) ? addr : addr "/" prefix
      key = "4:" netnum ":" prefix
      if (!(key in seen)) {
        seen[key] = 1
        printf "%s%010.0f%03d\t%s\n", "4", netnum, prefix, outline
      }
    } else {
      groups_str = expand_ipv6(ip)
      if (groups_str == "") { mark_invalid(orig); next }
      if (!explicit_prefix) prefix = 128
      if (prefix > 128) { mark_invalid(orig); next }
      split(groups_str, gv, " ")
      sortstr = ""
      for (i = 1; i <= 8; i++) {
        netbits = prefix - (i - 1) * 16
        if (netbits < 0) netbits = 0
        if (netbits > 16) netbits = 16
        hostbits = 16 - netbits
        divisor = 2 ^ hostbits
        gm = int(gv[i] / divisor) * divisor
        gv[i] = gm
        sortstr = sortstr dec2hex4(gm)
      }
      addr = dec2hex4(gv[1])
      for (i = 2; i <= 8; i++) addr = addr ":" dec2hex4(gv[i])
      outline = (prefix == 128) ? addr : addr "/" prefix
      key = "6:" sortstr ":" prefix
      if (!(key in seen)) {
        seen[key] = 1
        printf "%s%s%03d\t%s\n", "6", sortstr, prefix, outline
      }
    }
  }
  END {
    if (invalid_count > 0) {
      printf "[WARN] ip_sort: skipped %d unparsable/invalid line(s):\n", invalid_count > "/dev/stderr"
      lim = (invalid_count < 20) ? invalid_count : 20
      for (i = 1; i <= lim; i++) printf "  line %s\n", invalid_samples[i] > "/dev/stderr"
      if (invalid_count > 20) printf "  ... and %d more\n", invalid_count - 20 > "/dev/stderr"
    }
  }
  ' | sort | cut -f2-
}
