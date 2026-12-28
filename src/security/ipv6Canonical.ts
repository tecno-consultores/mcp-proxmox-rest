// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as net from 'node:net';

function stripZone(raw: string): string {
  const idx = raw.indexOf('%');
  return (idx === -1 ? raw : raw.slice(0, idx)).trim().toLowerCase();
}

function expandIpv4Tail(part: string): readonly string[] {
  const octets = part.split('.').map(Number);
  const hi = ((octets[0]! << 8) | octets[1]!).toString(16);
  const lo = ((octets[2]! << 8) | octets[3]!).toString(16);
  return [hi, lo];
}

function splitSideGroups(side: string): readonly string[] {
  if (side === '') {
    return [];
  }
  const raw = side.split(':');
  const last = raw[raw.length - 1]!;
  if (!last.includes('.')) {
    return raw;
  }
  return [...raw.slice(0, -1), ...expandIpv4Tail(last)];
}

function expandIpv6Groups(clean: string): readonly string[] {
  const halves = clean.split('::');
  const left = splitSideGroups(halves[0]!);
  if (halves.length === 1) {
    return left;
  }
  const right = splitSideGroups(halves[1]!);
  const zeros = Array<string>(8 - left.length - right.length).fill('0');
  return [...left, ...zeros, ...right];
}

export function parseIpv6ToBigInt(rawIp: string): bigint | null {
  const clean = stripZone(rawIp);
  if (!net.isIPv6(clean)) {
    return null;
  }
  let acc = 0n;
  for (const group of expandIpv6Groups(clean)) {
    acc = (acc << 16n) | BigInt(Number.parseInt(group, 16));
  }
  return acc;
}

export function bigIntToIpv4(v4Int: bigint): string {
  const a = Number((v4Int >> 24n) & 0xffn);
  const b = Number((v4Int >> 16n) & 0xffn);
  const c = Number((v4Int >> 8n) & 0xffn);
  const d = Number(v4Int & 0xffn);
  return `${a}.${b}.${c}.${d}`;
}

export function extractEmbeddedIpv4FromV6(v6: bigint): string | null {
  const prefix96 = v6 >> 32n;
  if (prefix96 === 0xffffn || prefix96 === 0x0064ff9b0000000000000000n) {
    return bigIntToIpv4(v6 & 0xffffffffn);
  }
  return null;
}

export function isIpv6BigIntInRange(value: bigint, base: bigint, prefixLen: number): boolean {
  const shift = BigInt(128 - prefixLen);
  return value >> shift === base >> shift;
}

const BLOCKED_V6_RANGES: readonly (readonly [bigint, number])[] = Object.freeze([
  [0n, 8], // 0000::/8 IANA reserved (::, ::1, non-mapped ::ffff:1:2:3, etc.)
  [0xfc00n << 112n, 7], // fc00::/7 ULA
  [0xfe80n << 112n, 10], // fe80::/10 link-local
  [0xfec0n << 112n, 10], // fec0::/10 deprecated site-local
  [0xff00n << 112n, 8], // ff00::/8 multicast
  [0x20010db8n << 96n, 32], // 2001:db8::/32 documentation
  [0x20010000n << 96n, 32], // 2001::/32 Teredo tunneling
  [0x2002n << 112n, 16], // 2002::/16 6to4 (embeds IPv4)
  [0x0100n << 112n, 64], // 100::/64 discard-only
  [0x0064ff9b0001n << 80n, 48], // 64:ff9b:1::/48 local-use NAT64
]);

export function isNonPublicIpv6BigInt(v6: bigint): boolean {
  return BLOCKED_V6_RANGES.some(([base, len]) => isIpv6BigIntInRange(v6, base, len));
}
