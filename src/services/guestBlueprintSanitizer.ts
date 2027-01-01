// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import * as net from 'node:net';
import { redactUnknown } from '../security/redactor.js';

export const MAX_MANIFEST_LIST_ITEMS = 100;

const MAC_ADDR_RE =
  /\b[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\b/g;
const NET_TOKEN_RE = /[0-9a-fA-F.:/]+/g;
const TOKEN_WORD_CHAR_RE = /\w/;
const CIDR_SUFFIX_RE = /^\/\d{1,3}$/;
const RFC5737_BASE_OCTET = 10;
const RFC5737_MAX_OCTET = 250;

export interface NetworkSanitizerState {
  readonly ipv4Map: Map<string, string>;
  readonly ipv6Map: Map<string, string>;
  readonly macMap: Map<string, string>;
}

export function createNetworkSanitizerState(): NetworkSanitizerState {
  return {
    ipv4Map: new Map<string, string>(),
    ipv6Map: new Map<string, string>(),
    macMap: new Map<string, string>(),
  };
}

function mapIpv4Address(ip: string, state: NetworkSanitizerState): string {
  const existing = state.ipv4Map.get(ip);
  if (existing !== undefined) {
    return existing;
  }
  const offset = state.ipv4Map.size % (RFC5737_MAX_OCTET - RFC5737_BASE_OCTET + 1);
  const replacement = `192.0.2.${RFC5737_BASE_OCTET + offset}`;
  state.ipv4Map.set(ip, replacement);
  return replacement;
}

function mapIpv6Address(ip: string, state: NetworkSanitizerState): string {
  const normalized = ip.toLowerCase();
  const existing = state.ipv6Map.get(normalized);
  if (existing !== undefined) {
    return existing;
  }
  const index = (state.ipv6Map.size + 16).toString(16);
  const replacement = `2001:db8::${index}`;
  state.ipv6Map.set(normalized, replacement);
  return replacement;
}

function mapMacAddress(mac: string, state: NetworkSanitizerState): string {
  const normalized = mac.toUpperCase();
  const existing = state.macMap.get(normalized);
  if (existing !== undefined) {
    return existing;
  }
  const idx = ((state.macMap.size % 250) + 1).toString(16).padStart(2, '0').toUpperCase();
  const replacement = `02:00:00:00:00:${idx}`;
  state.macMap.set(normalized, replacement);
  return replacement;
}

function splitOptionalCidr(token: string): { readonly host: string; readonly suffix: string } {
  const slash = token.indexOf('/');
  if (slash < 0) {
    return { host: token, suffix: '' };
  }
  const suffix = token.slice(slash);
  return CIDR_SUFFIX_RE.test(suffix)
    ? { host: token.slice(0, slash), suffix }
    : { host: '', suffix: '' };
}

function replaceNetToken(token: string, state: NetworkSanitizerState): string {
  const { host, suffix } = splitOptionalCidr(token);
  if (net.isIPv4(host)) {
    return `${mapIpv4Address(host, state)}${suffix}`;
  }
  if (host.includes(':') && net.isIPv6(host)) {
    return `${mapIpv6Address(host, state)}${suffix}`;
  }
  return token;
}

function isBoundedToken(full: string, offset: number, length: number): boolean {
  const prev = full.charAt(offset - 1);
  const next = full.charAt(offset + length);
  return !TOKEN_WORD_CHAR_RE.test(prev) && !TOKEN_WORD_CHAR_RE.test(next);
}

export function sanitizeNetworkString(input: string, state: NetworkSanitizerState): string {
  const withMacs = input.replaceAll(MAC_ADDR_RE, (mac) => mapMacAddress(mac, state));
  return withMacs.replaceAll(NET_TOKEN_RE, (token, offset: number, full: string) =>
    isBoundedToken(full, offset, token.length) ? replaceNetToken(token, state) : token
  );
}

const SKIP_NETWORK_KEYS: ReadonlySet<string> = new Set([
  'captured_at',
  'backup_time',
  'sha256',
  'ssh_key_fingerprints',
  'ssh_public_keys',
  'upids',
  'plan_id',
  'schema_version',
]);

function sanitizeRecordEntries(
  record: Record<string, unknown>,
  state: NetworkSanitizerState
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, val] of Object.entries(record)) {
    out[key] = SKIP_NETWORK_KEYS.has(key) ? val : sanitizeNetworkValue(val, state);
  }
  return out;
}

export function sanitizeNetworkValue(value: unknown, state: NetworkSanitizerState): unknown {
  if (typeof value === 'string') {
    return sanitizeNetworkString(value, state);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeNetworkValue(item, state));
  }
  if (value !== null && typeof value === 'object') {
    return sanitizeRecordEntries(value as Record<string, unknown>, state);
  }
  return value;
}

function stripTrailingEquals(raw: string): string {
  let end = raw.length;
  while (end > 0 && raw[end - 1] === '=') {
    end -= 1;
  }
  return raw.slice(0, end);
}

export function computeSshKeyFingerprint(publicKeyLine: string): string | null {
  const parts = publicKeyLine.trim().split(/\s+/);
  if (parts.length < 2) {
    return null;
  }
  const keyBlob = parts[1] ?? '';
  if (!/^[A-Za-z0-9+/=]{16,}$/.test(keyBlob)) {
    return null;
  }
  const decoded = Buffer.from(keyBlob, 'base64');
  if (decoded.length === 0) {
    return null;
  }
  const digest = stripTrailingEquals(crypto.createHash('sha256').update(decoded).digest('base64'));
  return `SHA256:${digest}`;
}

export function extractSshKeyFingerprints(keys: readonly string[]): readonly string[] {
  const out: string[] = [];
  for (const key of keys) {
    const fp = computeSshKeyFingerprint(key);
    if (fp !== null) {
      out.push(fp);
    }
  }
  return out;
}

export function decodeProxmoxSshKeys(raw: unknown): readonly string[] {
  if (typeof raw !== 'string' || raw.trim() === '') {
    return [];
  }
  let decoded = raw;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    decoded = raw;
  }
  return decoded
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

export function redactManifestRecord(record: Record<string, unknown>): Record<string, unknown> {
  return redactUnknown(record) as Record<string, unknown>;
}

export function boundArray<T>(
  items: readonly T[],
  limit = MAX_MANIFEST_LIST_ITEMS
): { readonly items: readonly T[]; readonly truncated: boolean; readonly total: number } {
  if (items.length <= limit) {
    return { items: [...items], truncated: false, total: items.length };
  }
  return { items: items.slice(0, limit), truncated: true, total: items.length };
}
