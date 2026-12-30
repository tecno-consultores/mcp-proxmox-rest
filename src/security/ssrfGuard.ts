// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as dns from 'node:dns';
import * as net from 'node:net';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import { isIpv6BigIntInRange, parseIpv6ToBigInt } from './ipv6Canonical.js';
import { hasControlCharacters, redactString } from './redactor.js';

export interface TargetUrlPolicy {
  readonly offlineMode?: boolean;
  readonly isExternalFeed?: boolean;
  readonly allowedCidrs?: readonly string[];
  readonly allowedHosts?: readonly string[];
}

const HEX_64_RE = /^[a-f0-9]{64}$/;

export function normalizeTlsFingerprint(raw: string): string {
  const cleaned = raw.replaceAll(':', '').trim().toLowerCase();
  if (!HEX_64_RE.test(cleaned)) {
    throw new ProxmoxSecurityError(
      'TLS_PIN_MISMATCH',
      'TLS SHA-256 fingerprint must be exactly 64 hexadecimal characters.',
      EXIT_GUARDRAIL
    );
  }
  return cleaned;
}

export function verifyTlsFingerprint(expectedRaw: string, actualRaw: string): void {
  const expected = Buffer.from(normalizeTlsFingerprint(expectedRaw), 'hex');
  const actual = Buffer.from(normalizeTlsFingerprint(actualRaw), 'hex');
  if (expected.length !== actual.length || !crypto.timingSafeEqual(expected, actual)) {
    throw new ProxmoxSecurityError(
      'TLS_PIN_MISMATCH',
      'Server TLS certificate SHA-256 fingerprint does not match pinned value.',
      EXIT_GUARDRAIL
    );
  }
}

function ipv4ToInt(ip: string): number {
  const octets = ip.split('.').map((part) => Number(part));
  let acc = 0;
  for (const octet of octets) {
    acc = acc * 256 + octet;
  }
  return acc >>> 0;
}

const DECIMAL_PREFIX_RE = /^\d+$/;

function parseDecimalPrefix(raw: string | undefined): number {
  if (raw === undefined || !DECIMAL_PREFIX_RE.test(raw)) {
    return Number.NaN;
  }
  return Number.parseInt(raw, 10);
}

function isValidIpv4Prefix(prefix: number): boolean {
  return Number.isInteger(prefix) && prefix >= 0 && prefix <= 32;
}

function parseCidrParts(cidr: string): readonly [string, number] {
  const parts = cidr.split('/');
  const network = parts[0] ?? '';
  const prefix = parseDecimalPrefix(parts[1]);
  if (parts.length !== 2 || !net.isIPv4(network) || !isValidIpv4Prefix(prefix)) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `Unsupported or invalid IPv4 CIDR entry: ${cidr}`,
      EXIT_GUARDRAIL
    );
  }
  return [network, prefix];
}

export function isIpv4InCidr(ip: string, cidr: string): boolean {
  if (!net.isIPv4(ip)) {
    return false;
  }
  const [network, prefix] = parseCidrParts(cidr);
  if (prefix === 0) {
    return true;
  }
  const mask = (~0 << (32 - prefix)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(network) & mask);
}

function isValidIpv6Prefix(prefix: number): boolean {
  return Number.isInteger(prefix) && prefix >= 0 && prefix <= 128;
}

function parseIpv6CidrParts(cidr: string): readonly [bigint, number] | null {
  const parts = cidr.split('/');
  if (parts.length !== 2) {
    return null;
  }
  const netBig = parseIpv6ToBigInt(parts[0] ?? '');
  const prefix = parseDecimalPrefix(parts[1]);
  return netBig !== null && isValidIpv6Prefix(prefix) ? [netBig, prefix] : null;
}

export function isIpv6InCidr(ip: string, cidr: string): boolean {
  const ipBig = parseIpv6ToBigInt(ip);
  const parsed = parseIpv6CidrParts(cidr);
  if (ipBig === null || parsed === null) {
    return false;
  }
  return parsed[1] === 0 ? true : isIpv6BigIntInRange(ipBig, parsed[0], parsed[1]);
}

export function isIpInCidr(ip: string, cidr: string): boolean {
  if (cidr.includes(':')) {
    return isIpv6InCidr(ip, cidr);
  }
  return isIpv4InCidr(ip, cidr);
}

export function validateCidrEntry(cidr: string): void {
  if (cidr.includes(':')) {
    if (parseIpv6CidrParts(cidr) === null) {
      throw new ProxmoxSecurityError(
        'SSRF_BLOCKED',
        `Unsupported or invalid IPv6 CIDR entry: ${cidr}`,
        EXIT_GUARDRAIL
      );
    }
    return;
  }
  parseCidrParts(cidr);
}

export type TargetDnsLookupFn = (
  hostname: string
) => Promise<readonly { readonly address: string }[]>;

async function defaultTargetDnsLookup(
  hostname: string
): Promise<readonly { readonly address: string }[]> {
  return dns.promises.lookup(hostname, { all: true, verbatim: true });
}

function parseRawUrl(rawUrl: string): URL {
  if (hasControlCharacters(rawUrl)) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      'Target URL contains forbidden control characters.',
      EXIT_GUARDRAIL
    );
  }
  try {
    return new URL(rawUrl);
  } catch {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `Invalid target URL: ${redactString(rawUrl)}`,
      EXIT_GUARDRAIL
    );
  }
}

function parseHttpsUrl(rawUrl: string): URL {
  const parsed = parseRawUrl(rawUrl);
  if (parsed.protocol !== 'https:') {
    throw new ProxmoxSecurityError(
      'HTTPS_REQUIRED',
      `Only https:// targets are permitted; received ${parsed.protocol}`,
      EXIT_GUARDRAIL
    );
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new ProxmoxSecurityError(
      'CLEARTEXT_SECRET_FORBIDDEN',
      'Embedded URL credentials (userinfo) are forbidden.',
      EXIT_GUARDRAIL
    );
  }
  return parsed;
}

function stripHostBrackets(hostname: string): string {
  return hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
}

function matchesHostOrCidr(hostname: string, policy: TargetUrlPolicy): boolean {
  const hostMatch = (policy.allowedHosts ?? []).some(
    (entry) => entry.toLowerCase() === hostname.toLowerCase()
  );
  if (hostMatch) {
    return true;
  }
  const cleanHost = stripHostBrackets(hostname);
  return (policy.allowedCidrs ?? []).some((cidr) => isIpInCidr(cleanHost, cidr));
}

function assertIpInAllowedCidrs(ip: string, cidrs: readonly string[], label: string): void {
  if (!cidrs.some((cidr) => isIpInCidr(ip, cidr))) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `Target host '${label}' is outside configured PROXMOX_ALLOWED_CIDRS.`,
      EXIT_GUARDRAIL
    );
  }
}

async function resolveHostnameOrThrow(
  cleanHost: string,
  dnsLookup: TargetDnsLookupFn
): Promise<readonly { readonly address: string }[]> {
  try {
    const records = await dnsLookup(cleanHost);
    if (records.length === 0) {
      throw new Error('empty');
    }
    return records;
  } catch {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `DNS resolution failed for target host '${cleanHost}'.`,
      EXIT_GUARDRAIL
    );
  }
}

function assertAllRecordsAllowed(
  records: readonly { readonly address: string }[],
  cidrs: readonly string[],
  label: string
): void {
  for (const rec of records) {
    assertIpInAllowedCidrs(rec.address, cidrs, label);
  }
}

async function resolveAndCheckHostCidrs(
  cleanHost: string,
  cidrs: readonly string[],
  dnsLookup: TargetDnsLookupFn
): Promise<string | undefined> {
  if (net.isIP(cleanHost) !== 0) {
    assertIpInAllowedCidrs(cleanHost, cidrs, cleanHost);
    return cleanHost;
  }
  const records = await resolveHostnameOrThrow(cleanHost, dnsLookup);
  assertAllRecordsAllowed(records, cidrs, cleanHost);
  return records[0]?.address;
}

export async function assertTargetDnsAllowed(
  parsedUrl: URL,
  policy: TargetUrlPolicy = {},
  dnsLookup: TargetDnsLookupFn = defaultTargetDnsLookup
): Promise<string | undefined> {
  const cidrs = policy.allowedCidrs;
  if (!hasEntries(cidrs)) {
    return undefined;
  }
  return resolveAndCheckHostCidrs(stripHostBrackets(parsedUrl.hostname), cidrs!, dnsLookup);
}

function hasEntries(list: readonly string[] | undefined): boolean {
  return list !== undefined && list.length > 0;
}

function hasAllowlist(policy: TargetUrlPolicy): boolean {
  return hasEntries(policy.allowedCidrs) || hasEntries(policy.allowedHosts);
}

function assertDestinationAllowed(hostname: string, policy: TargetUrlPolicy): void {
  if (hasAllowlist(policy) && !matchesHostOrCidr(hostname, policy)) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `Target host '${hostname}' is outside configured SSRF allowlist.`,
      EXIT_GUARDRAIL
    );
  }
}

export function validateTargetUrlPreDns(rawUrl: string, policy: TargetUrlPolicy = {}): URL {
  if (!hasEntries(policy.allowedCidrs)) {
    return validateTargetUrl(rawUrl, policy);
  }
  const preliminary = validateTargetUrl(rawUrl, {
    offlineMode: Boolean(policy.offlineMode),
    isExternalFeed: Boolean(policy.isExternalFeed),
  });
  const cleanHost = stripHostBrackets(preliminary.hostname);
  if (net.isIP(cleanHost) !== 0) {
    return validateTargetUrl(rawUrl, policy);
  }
  const hostOnlyPolicy: TargetUrlPolicy = {
    offlineMode: Boolean(policy.offlineMode),
    isExternalFeed: Boolean(policy.isExternalFeed),
    ...(hasEntries(policy.allowedHosts) ? { allowedHosts: policy.allowedHosts! } : {}),
  };
  return validateTargetUrl(rawUrl, hostOnlyPolicy);
}

export function validateTargetUrl(rawUrl: string, policy: TargetUrlPolicy = {}): URL {
  if (policy.offlineMode && policy.isExternalFeed) {
    throw new ProxmoxSecurityError(
      'OFFLINE_BLOCKED',
      'External network request blocked because PROXMOX_OFFLINE=true.',
      EXIT_GUARDRAIL
    );
  }
  const parsed = parseHttpsUrl(rawUrl);
  assertDestinationAllowed(parsed.hostname, policy);
  return parsed;
}
