"use strict";

const { withoutBlockListData } = require("../ip-policy-data");

// Hoisted out of findPublicIpInCode so the literal regexes aren't recompiled
// every time the auditor inspects a file.
const PUBLIC_URL_IP_REGEX = /\bhttps?:\/\/((?:\d{1,3}\.){3}\d{1,3})(?::\d+)?\b/g;
const QUOTED_IP_REGEX = /["'`]((?:\d{1,3}\.){3}\d{1,3})["'`]/g;
// Dotted-quad IPv4 is only one of several ways to spell a host. A URL host can
// also be a bare 32-bit DECIMAL dword (`http://2130706433/` == 127.0.0.1), a
// HEX dword (`http://0x7f000001/`), or a bracketed IPv6 literal
// (`http://[2001:db8::1]/`). Node/curl/browsers all resolve these, so they are
// exfil hosts that dotted-quad-only matching misses. We recognise the URL-host
// forms and convert the numeric ones to a dotted quad for the private/loopback
// check, so decimal 2130706433 correctly counts as loopback (not public).
const URL_DECIMAL_HOST_REGEX = /\bhttps?:\/\/(\d{5,10})(?:[:/?#]|$)/g;
const URL_HEX_HOST_REGEX = /\bhttps?:\/\/(0[xX][0-9A-Fa-f]{5,8})(?:[:/?#]|$)/g;
const URL_IPV6_HOST_REGEX = /\bhttps?:\/\/\[([0-9A-Fa-f:]{2,45})\](?::\d+)?/g;

// Convert a 32-bit integer to dotted-quad ("a.b.c.d"), or null if out of range.
function dwordToDottedQuad(value) {
  if (!Number.isFinite(value) || value < 0 || value > 0xffffffff) return null;
  return [
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff
  ].join(".");
}

function findPublicIpInCode(content) {
  content = withoutBlockListData(content);
  // (a) full URL form: http://1.2.3.4 or https://1.2.3.4
  for (const urlIp of content.matchAll(PUBLIC_URL_IP_REGEX)) {
    if (!isPrivateIp(urlIp[1])) return urlIp[0];
  }
  // (b) decimal-dword URL host: http://2130706433/ (== 127.0.0.1).
  for (const decHost of content.matchAll(URL_DECIMAL_HOST_REGEX)) {
    const dotted = dwordToDottedQuad(Number(decHost[1]));
    if (dotted && !isPrivateIp(dotted)) return decHost[0];
  }
  // (c) hex-dword URL host: http://0x7f000001/ (== 127.0.0.1).
  for (const hexHost of content.matchAll(URL_HEX_HOST_REGEX)) {
    const dotted = dwordToDottedQuad(parseInt(hexHost[1], 16));
    if (dotted && !isPrivateIp(dotted)) return hexHost[0];
  }
  // (d) bracketed IPv6 URL host: http://[2001:db8::1]/ — loopback/link-local/
  // unique-local are treated as private; anything else is a public exfil host.
  for (const v6Host of content.matchAll(URL_IPV6_HOST_REGEX)) {
    if (!isPrivateIpv6(v6Host[1])) return v6Host[0];
  }
  // (e) quoted-string IPv4 literals (hostname / host fields, sockets, etc.)
  QUOTED_IP_REGEX.lastIndex = 0;
  let m;
  while ((m = QUOTED_IP_REGEX.exec(content)) !== null) {
    if (!isPrivateIp(m[1])) return m[0];
  }
  return null;
}

function isPrivateIp(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 169 && b === 254) return true;
  return false;
}

// Coarse private/reserved classifier for an IPv6 URL host. We only need to keep
// loopback (::1), link-local (fe80::/10), and unique-local (fc00::/7) from
// reading as a public exfil destination; everything else (global unicast,
// documentation prefix, mapped forms) is treated as public.
function isPrivateIpv6(host) {
  const h = host.toLowerCase();
  if (h === "::1" || h === "::") return true;
  if (h.startsWith("fe8") || h.startsWith("fe9") || h.startsWith("fea") || h.startsWith("feb")) {
    return true; // fe80::/10 link-local
  }
  if (h.startsWith("fc") || h.startsWith("fd")) return true; // fc00::/7 unique-local
  // IPv4-mapped / -compatible loopback (e.g. ::ffff:127.0.0.1).
  const embedded = h.match(/(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (embedded && isPrivateIp(embedded[1])) return true;
  return false;
}

module.exports = { findPublicIpInCode };
