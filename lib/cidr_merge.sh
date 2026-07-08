#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Lossless CIDR aggregation. Reads ip_sort output (normalized, host bits
# masked, deduped, sorted, IPv4 before IPv6 - see lib/ip_sort.sh) from
# stdin and prints the minimal set of CIDR blocks covering EXACTLY the
# same addresses to stdout:
#
#   - adjacent blocks are merged        (10.0.0.0/25 + 10.0.0.128/25 -> 10.0.0.0/24)
#   - contained/overlapping blocks fold (10.0.0.0/16 + 10.0.5.0/24    -> 10.0.0.0/16)
#   - gaps are never bridged            (10.0.0.0/25 + 10.0.1.0/25 stay separate)
#
# The output covers the same address set as the input - no address is
# added and none is dropped - it is only a more compact representation,
# which keeps UniFi firewall groups (and the gateway's ipsets) small.
#
# Works for both IPv4 and IPv6. Addresses are handled as arrays of 16-bit
# limbs (2 for IPv4, 8 for IPv6) so IPv6's 128-bit space never touches
# awk's 53-bit float precision limit. Input lines MUST be in ip_sort's
# output format; this is an internal pipeline stage, not a general parser.

_CIDR_MERGE_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_CIDR_MERGE_LIB_DIR/shell_compat.sh"

cidr_aggregate() {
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
  # Compare two limb arrays (most significant limb first): -1, 0, or 1.
  function limb_cmp(a, b, nl,    i) {
    for (i = 1; i <= nl; i++) {
      if (a[i] < b[i]) return -1
      if (a[i] > b[i]) return 1
    }
    return 0
  }
  function limb_copy(dst, src, nl,    i) {
    for (i = 1; i <= nl; i++) dst[i] = src[i]
  }
  # a = a + 1. Returns 1 if it wrapped past the top of the address space.
  function limb_inc(a, nl,    i) {
    for (i = nl; i >= 1; i--) {
      if (a[i] < 65535) { a[i]++; return 0 }
      a[i] = 0
    }
    return 1
  }
  # Number of trailing zero bits (bits if the value is all-zero).
  function limb_tz(a, nl, bits,    i, v, c) {
    c = 0
    for (i = nl; i >= 1; i--) {
      v = a[i]
      if (v == 0) { c += 16; continue }
      while (v % 2 == 0) { c++; v = int(v / 2) }
      return c
    }
    return bits
  }
  # t = s with its low k bits set to 1. Callers guarantee the low k bits
  # of s are already 0 (s is aligned), so plain addition never carries.
  function limb_or_low(t, s, k, nl,    i, full, rem) {
    limb_copy(t, s, nl)
    full = int(k / 16)
    rem = k % 16
    for (i = 0; i < full; i++) t[nl - i] = 65535
    if (rem > 0) t[nl - full] = t[nl - full] + (2 ^ rem - 1)
  }
  function print_cidr(s, prefix, nl, bits, fam,    out, i) {
    if (fam == 4) {
      out = int(s[1] / 256) "." (s[1] % 256) "." int(s[2] / 256) "." (s[2] % 256)
    } else {
      out = sprintf("%04x", s[1])
      for (i = 2; i <= 8; i++) out = out sprintf(":%04x", s[i])
    }
    if (prefix < bits) out = out "/" prefix
    print out
  }
  # Emit the minimal CIDR cover of the inclusive range [s0, e]: repeatedly
  # take the largest block that starts at s, is aligned, and does not run
  # past e. k=0 (a single address) always fits, so the loop always
  # terminates.
  function emit_cover(s0, e, nl, bits, fam,    s, t, k, tz) {
    limb_copy(s, s0, nl)
    while (1) {
      tz = limb_tz(s, nl, bits)
      if (tz > bits) tz = bits
      for (k = tz; k >= 0; k--) {
        limb_or_low(t, s, k, nl)
        if (limb_cmp(t, e, nl) <= 0) break
      }
      print_cidr(s, bits - k, nl, bits, fam)
      if (limb_cmp(t, e, nl) == 0) return
      limb_copy(s, t, nl)
      limb_inc(s, nl)
    }
  }
  {
    line = $0
    if (line == "") next

    slash = index(line, "/")
    if (slash > 0) {
      ip = substr(line, 1, slash - 1)
      prefix = substr(line, slash + 1) + 0
    } else {
      ip = line
      prefix = -1
    }

    if (index(ip, ":") > 0) {
      fam = 6; nl = 8; bits = 128
      split(ip, g, ":")
      for (i = 1; i <= 8; i++) S[i] = hex2dec(g[i])
    } else {
      fam = 4; nl = 2; bits = 32
      split(ip, o, ".")
      S[1] = o[1] * 256 + o[2]
      S[2] = o[3] * 256 + o[4]
    }
    if (prefix < 0) prefix = bits
    limb_or_low(E, S, bits - prefix, nl)

    if (have && fam == cfam) {
      # Merge when S <= CE + 1 (overlapping or exactly adjacent). If CE is
      # the top of the address space, everything after it merges.
      limb_copy(T, CE, nl)
      ov = limb_inc(T, nl)
      if (ov || limb_cmp(S, T, nl) <= 0) {
        if (limb_cmp(E, CE, nl) > 0) limb_copy(CE, E, nl)
        next
      }
    }
    if (have) emit_cover(CS, CE, cnl, cbits, cfam)
    limb_copy(CS, S, nl)
    limb_copy(CE, E, nl)
    cfam = fam; cnl = nl; cbits = bits
    have = 1
  }
  END {
    if (have) emit_cover(CS, CE, cnl, cbits, cfam)
  }
  '
}
