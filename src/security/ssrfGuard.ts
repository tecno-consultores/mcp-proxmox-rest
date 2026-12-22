// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as net from 'node:net';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import { isIpv6BigIntInRange, parseIpv6ToBigInt } from './ipv6Canonical.js';
import { hasControlCharacters } from './redactor.js';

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

function isValidIpv4Prefix(prefix: number): boolean {
  return Number.isInteger(prefix) && prefix >= 0 && prefix <= 32;
}

function parseCidrParts(cidr: string): readonly [string, number] {
  const parts = cidr.split('/');
  const network = parts[0] ?? '';
  const prefix = Number(parts[1]);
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
  const prefix = Number(parts[1]);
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
    throw new ProxmoxSecurityError('SSRF_BLOCKED', `Invalid target URL: ${rawUrl}`, EXIT_GUARDRAIL);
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

function matchesHostOrCidr(hostname: string, policy: TargetUrlPolicy): boolean {
  const hostMatch = (policy.allowedHosts ?? []).some(
    (entry) => entry.toLowerCase() === hostname.toLowerCase()
  );
  if (hostMatch) {
    return true;
  }
  return (policy.allowedCidrs ?? []).some((cidr) => isIpv4InCidr(hostname, cidr));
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
