// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as dns from 'node:dns';
import * as net from 'node:net';
import { Agent, fetch as undiciFetch } from 'undici';
import { PACKAGE_VERSION } from '../version.js';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from './errors.js';
import {
  extractEmbeddedIpv4FromV6,
  isNonPublicIpv6BigInt,
  parseIpv6ToBigInt,
} from './ipv6Canonical.js';
import { hasControlCharacters } from './redactor.js';

export const PVE_DOCS_ORIGIN = 'https://pve.proxmox.com';
export const PVE_APIDOC_URL = 'https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js';
export const PBS_DOCS_ORIGIN = 'https://pbs.proxmox.com';
export const PBS_APIDOC_URL = 'https://pbs.proxmox.com/docs/api-viewer/apidoc.js';
export const NPM_REGISTRY_ORIGIN = 'https://registry.npmjs.org';
export const NPM_PACKAGE_LATEST_PATH = '/@sinfallas/mcp-proxmox-rest/latest';
export const NPM_PACKAGE_LATEST_URL = `${NPM_REGISTRY_ORIGIN}${NPM_PACKAGE_LATEST_PATH}`;

export const MAX_APIDOC_BYTES = 8 * 1024 * 1024;
export const MAX_DOC_HTML_BYTES = 2 * 1024 * 1024;
export const MAX_NVD_BYTES = 4 * 1024 * 1024;
export const MAX_NPM_REGISTRY_BYTES = 64 * 1024;
export const DEFAULT_EXTERNAL_TIMEOUT_MS = 10_000;

const DEFAULT_USER_AGENT = `mcp-proxmox-rest/${PACKAGE_VERSION}`;

const ALLOWED_HOST_PREFIXES: Readonly<Record<string, string>> = Object.freeze({
  'pve.proxmox.com': '/pve-docs/',
  'pbs.proxmox.com': '/docs/',
});

interface Ipv4PrefixBlock {
  readonly network: number;
  readonly mask: number;
}

function cidrMask(prefixBits: number): number {
  return (~0 << (32 - prefixBits)) >>> 0;
}

const BLOCKED_IPV4_PREFIXES: readonly Ipv4PrefixBlock[] = Object.freeze([
  { network: 0x00000000, mask: cidrMask(8) },
  { network: 0x0a000000, mask: cidrMask(8) },
  { network: 0x64400000, mask: cidrMask(10) },
  { network: 0x7f000000, mask: cidrMask(8) },
  { network: 0xa9fe0000, mask: cidrMask(16) },
  { network: 0xac100000, mask: cidrMask(12) },
  { network: 0xc0000000, mask: cidrMask(24) },
  { network: 0xc0000200, mask: cidrMask(24) },
  { network: 0xc0a80000, mask: cidrMask(16) },
  { network: 0xc6120000, mask: cidrMask(15) },
  { network: 0xc6336400, mask: cidrMask(24) }, // 198.51.100.0/24 TEST-NET-2
  { network: 0xcb007100, mask: cidrMask(24) }, // 203.0.113.0/24 TEST-NET-3
  { network: 0xe0000000, mask: cidrMask(4) },
  { network: 0xf0000000, mask: cidrMask(4) },
]);

function ipv4ToUint32(ip: string): number {
  let acc = 0;
  for (const part of ip.split('.')) {
    acc = acc * 256 + Number.parseInt(part, 10);
  }
  return acc >>> 0;
}

function isBlockedIpv4(ip: string): boolean {
  const val = ipv4ToUint32(ip);
  return BLOCKED_IPV4_PREFIXES.some((block) => (val & block.mask) >>> 0 === block.network);
}

const SENSITIVE_REDIRECT_HEADERS: ReadonlySet<string> = new Set([
  'authorization',
  'cookie',
  'x-api-key',
  'apikey',
  'proxy-authorization',
]);

export type DnsLookupAllFn = (hostname: string) => Promise<readonly { readonly address: string }[]>;

export interface SafeExternalFetchOptions {
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly allowedRedirectValidator?: (nextUrl: string) => URL;
  readonly maxRedirects?: number;
  readonly offlineMode?: boolean;
  readonly signal?: AbortSignal;
}

export interface SafeExternalFetchResult {
  readonly status: number;
  readonly body: string;
}

function stripIpv6Zone(raw: string): string {
  const idx = raw.indexOf('%');
  return idx === -1 ? raw : raw.slice(0, idx);
}

function isBlockedIpv6(rawIp: string): boolean {
  const v6 = parseIpv6ToBigInt(rawIp);
  if (v6 === null) {
    return true;
  }
  const embeddedV4 = extractEmbeddedIpv4FromV6(v6);
  if (embeddedV4 !== null) {
    return isBlockedIpv4(embeddedV4);
  }
  return isNonPublicIpv6BigInt(v6);
}

export function isBlockedNonPublicIp(rawIp: string): boolean {
  const trimmed = rawIp.trim();
  if (net.isIPv4(trimmed)) {
    return isBlockedIpv4(trimmed);
  }
  if (net.isIPv6(stripIpv6Zone(trimmed))) {
    return isBlockedIpv6(trimmed);
  }
  return true;
}

function decodeOnce(raw: string): string {
  try {
    return decodeURIComponent(raw);
  } catch {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      'Malformed percent-encoding in external URL.',
      EXIT_GUARDRAIL
    );
  }
}

function decodeUpToThreeTimes(raw: string): string {
  let current = raw;
  for (let i = 0; i < 3; i += 1) {
    const next = decodeOnce(current);
    if (next === current) {
      return current;
    }
    current = next;
  }
  return current;
}

function assertCleanInput(raw: string): void {
  if (raw.length === 0 || hasControlCharacters(raw) || raw.includes('\\')) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      'External URL contains forbidden control characters or backslashes.',
      EXIT_GUARDRAIL
    );
  }
}

function assertNoTraversal(pathname: string): void {
  const decoded = decodeUpToThreeTimes(pathname).normalize('NFKC');
  if (decoded.includes('\\') || decoded.includes('%') || hasControlCharacters(decoded)) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      'External URL path contains forbidden characters (control or residual percent-encoding).',
      EXIT_GUARDRAIL
    );
  }
  const segments = decoded.split('/');
  if (segments.some((seg) => seg === '.' || seg === '..')) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      'Path traversal detected in external URL.',
      EXIT_GUARDRAIL
    );
  }
}

function assertNoCredentialsOrNonDefaultPort(parsed: URL): void {
  if (parsed.username !== '' || parsed.password !== '') {
    throw new ProxmoxSecurityError(
      'CLEARTEXT_SECRET_FORBIDDEN',
      'Userinfo credentials are forbidden in external URLs.',
      EXIT_GUARDRAIL
    );
  }
  if (parsed.port !== '' && parsed.port !== '443') {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      'Only standard HTTPS port 443 is permitted for external docs.',
      EXIT_GUARDRAIL
    );
  }
}

function extractRawPathBeforeNormalization(candidate: string): string {
  const schemeIdx = candidate.indexOf('://');
  if (schemeIdx === -1) {
    return candidate.split(/[?#]/, 1)[0] ?? candidate;
  }
  const pathStart = candidate.indexOf('/', schemeIdx + 3);
  if (pathStart === -1) {
    return '/';
  }
  return candidate.slice(pathStart).split(/[?#]/, 1)[0] ?? '/';
}

function buildRelativeDocCandidate(trimmed: string, defaultProduct: 'pve' | 'pbs'): string {
  let cleanRel = trimmed;
  while (cleanRel.startsWith('/')) {
    cleanRel = cleanRel.slice(1);
  }
  if (cleanRel.startsWith('pve-docs/')) {
    return `${PVE_DOCS_ORIGIN}/${cleanRel}`;
  }
  if (cleanRel.startsWith('docs/')) {
    return `${PBS_DOCS_ORIGIN}/${cleanRel}`;
  }
  return defaultProduct === 'pbs'
    ? `${PBS_DOCS_ORIGIN}/docs/${cleanRel}`
    : `${PVE_DOCS_ORIGIN}/pve-docs/${cleanRel}`;
}

function buildDocsCandidateUrl(docPathOrUrl: string, defaultProduct: 'pve' | 'pbs'): string {
  const trimmed = docPathOrUrl.trim();
  assertCleanInput(trimmed);
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    return trimmed;
  }
  return buildRelativeDocCandidate(trimmed, defaultProduct);
}

function parseUrlOrThrow(candidate: string): URL {
  try {
    return new URL(candidate);
  } catch {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      'Invalid Proxmox documentation URL.',
      EXIT_GUARDRAIL
    );
  }
}

function assertAllowedHostAndPrefix(parsed: URL): void {
  if (parsed.protocol !== 'https:') {
    throw new ProxmoxSecurityError(
      'HTTPS_REQUIRED',
      'Only HTTPS protocol is permitted for external documentation.',
      EXIT_GUARDRAIL
    );
  }
  assertNoCredentialsOrNonDefaultPort(parsed);
  const host = parsed.hostname.toLowerCase();
  const requiredPrefix = net.isIP(host) === 0 ? ALLOWED_HOST_PREFIXES[host] : undefined;
  if (requiredPrefix === undefined) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `External host '${host}' is outside the Proxmox docs allowlist.`,
      EXIT_GUARDRAIL
    );
  }
  if (!parsed.pathname.startsWith(requiredPrefix)) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `Documentation path on '${host}' must start with '${requiredPrefix}'.`,
      EXIT_GUARDRAIL
    );
  }
}

export function assertAllowedProxmoxDocUrl(
  docPathOrUrl: string,
  defaultProduct: 'pve' | 'pbs' = 'pve'
): URL {
  const candidate = buildDocsCandidateUrl(docPathOrUrl, defaultProduct);
  assertNoTraversal(extractRawPathBeforeNormalization(candidate));
  const parsed = parseUrlOrThrow(candidate);
  assertAllowedHostAndPrefix(parsed);
  assertNoTraversal(parsed.pathname);
  return parsed;
}

export function assertAllowedApiDocUrl(product: 'pve' | 'pbs'): URL {
  return assertAllowedProxmoxDocUrl(product === 'pbs' ? PBS_APIDOC_URL : PVE_APIDOC_URL, product);
}

function assertHttpsRegistryProtocol(parsed: URL): void {
  if (parsed.protocol !== 'https:') {
    throw new ProxmoxSecurityError(
      'HTTPS_REQUIRED',
      'Only HTTPS protocol is permitted for external registry checks.',
      EXIT_GUARDRAIL
    );
  }
  assertNoCredentialsOrNonDefaultPort(parsed);
}

function isExactAllowedNpmUrl(parsed: URL): boolean {
  return (
    parsed.hostname.toLowerCase() === 'registry.npmjs.org' &&
    parsed.pathname === NPM_PACKAGE_LATEST_PATH &&
    parsed.search === '' &&
    parsed.hash === ''
  );
}

export function assertAllowedNpmRegistryUrl(rawUrl: string = NPM_PACKAGE_LATEST_URL): URL {
  const candidate = rawUrl.trim();
  assertCleanInput(candidate);
  assertNoTraversal(extractRawPathBeforeNormalization(candidate));
  const parsed = parseUrlOrThrow(candidate);
  assertHttpsRegistryProtocol(parsed);
  if (!isExactAllowedNpmUrl(parsed)) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `External URL '${parsed.origin}${parsed.pathname}' is outside the npm registry allowlist.`,
      EXIT_GUARDRAIL
    );
  }
  return parsed;
}

async function defaultDnsLookupAll(
  hostname: string
): Promise<readonly { readonly address: string }[]> {
  return dns.promises.lookup(hostname, { all: true });
}

function hasBlockedResolvedRecord(records: readonly { readonly address: string }[]): boolean {
  return records.length === 0 || records.some((r) => isBlockedNonPublicIp(r.address));
}

async function assertResolvedDnsPublic(
  url: URL,
  options: SafeExternalFetchOptions
): Promise<readonly { readonly address: string }[]> {
  if (options.fetchFn !== undefined && options.dnsLookupFn === undefined) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'safeExternalFetch requires dnsLookupFn whenever a custom fetchFn is injected (anti-SSRF).',
      EXIT_GUARDRAIL
    );
  }
  const lookup = options.dnsLookupFn ?? defaultDnsLookupAll;
  const records = await lookup(url.hostname).catch(() => {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `DNS resolution failed for external host '${url.hostname}'.`,
      EXIT_GUARDRAIL
    );
  });
  if (hasBlockedResolvedRecord(records)) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `DNS resolved '${url.hostname}' to a blocked non-public IP address.`,
      EXIT_GUARDRAIL
    );
  }
  return records;
}

export function createPinnedIpAgent(pinnedAddress: string, caPem?: string): Agent {
  const family = net.isIPv6(pinnedAddress) ? 6 : 4;
  return new Agent({
    connect: {
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
      ...(caPem !== undefined ? { ca: caPem } : {}),
      lookup: (_hostname, opts, cb) => {
        const callback = cb as (...args: unknown[]) => void;
        if (opts?.all === true) {
          callback(null, [{ address: pinnedAddress, family }]);
          return;
        }
        callback(null, pinnedAddress, family);
      },
    },
  });
}

async function fetchWithPinnedIp(
  url: URL,
  init: RequestInit,
  pinnedAddress: string
): Promise<Response> {
  const dispatcher = createPinnedIpAgent(pinnedAddress);
  try {
    return await undiciFetch(url.toString(), {
      method: 'GET',
      redirect: init.redirect === 'manual' ? 'manual' : 'error',
      signal: init.signal ?? null,
      headers: init.headers as Record<string, string>,
      dispatcher,
    });
  } finally {
    void dispatcher.close().catch(() => undefined);
  }
}

function stripSensitiveRedirectHeaders(
  headers: Readonly<Record<string, string>> | undefined
): Readonly<Record<string, string>> | undefined {
  if (headers === undefined) {
    return undefined;
  }
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!SENSITIVE_REDIRECT_HEADERS.has(key.toLowerCase())) {
      out[key] = value;
    }
  }
  return out;
}

export function assertAllowedNvdUrl(rawUrl: string): URL {
  const trimmed = rawUrl.trim();
  assertCleanInput(trimmed);
  assertNoTraversal(extractRawPathBeforeNormalization(trimmed));
  const parsed = parseUrlOrThrow(trimmed);
  if (parsed.protocol !== 'https:') {
    throw new ProxmoxSecurityError('HTTPS_REQUIRED', 'NVD feed requires HTTPS.', EXIT_GUARDRAIL);
  }
  assertNoCredentialsOrNonDefaultPort(parsed);
  if (parsed.hostname.toLowerCase() !== 'services.nvd.nist.gov') {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `NVD feed URL host '${parsed.hostname}' is not allowlisted; only services.nvd.nist.gov is allowed.`,
      EXIT_GUARDRAIL
    );
  }
  if (
    parsed.pathname !== '/rest/json/cves/2.0' &&
    !parsed.pathname.startsWith('/rest/json/cves/2.0/')
  ) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      `NVD feed URL path '${parsed.pathname}' is not allowlisted; must target /rest/json/cves/2.0.`,
      EXIT_GUARDRAIL
    );
  }
  return parsed;
}

export async function readStreamBounded(
  body: ReadableStream<Uint8Array>,
  maxBytes: number,
  controller: AbortController
): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  const iterable = body as unknown as AsyncIterable<Uint8Array>;
  for await (const chunk of iterable) {
    const buf = Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      controller.abort();
      await body.cancel().catch(() => undefined);
      throw new ProxmoxSecurityError(
        'RESPONSE_TOO_LARGE',
        `External response exceeded ${maxBytes} bytes.`,
        EXIT_GUARDRAIL
      );
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readBoundedText(
  response: Response,
  maxBytes: number,
  controller: AbortController
): Promise<string> {
  if (response.body !== null) {
    return readStreamBounded(response.body, maxBytes, controller);
  }
  const text = await response.text();
  if (Buffer.byteLength(text, 'utf8') > maxBytes) {
    throw new ProxmoxSecurityError(
      'RESPONSE_TOO_LARGE',
      `External response exceeded ${maxBytes} bytes.`,
      EXIT_GUARDRAIL
    );
  }
  return text;
}

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);

function getRedirectLocation(response: Response): string | null {
  return REDIRECT_STATUSES.has(response.status)
    ? (response.headers?.get('location') ?? null)
    : null;
}

function resolveNextRedirectUrl(
  response: Response,
  currentUrl: URL,
  options: SafeExternalFetchOptions,
  redirectsLeft: number
): URL | null {
  const location = getRedirectLocation(response);
  if (location === null || options.allowedRedirectValidator === undefined) {
    return null;
  }
  if (redirectsLeft <= 0) {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      'Maximum redirect depth exceeded for external URL.',
      EXIT_GUARDRAIL
    );
  }
  let candidate: string;
  try {
    candidate = new URL(location, currentUrl).toString();
  } catch {
    throw new ProxmoxSecurityError(
      'SSRF_BLOCKED',
      'Invalid redirect Location header.',
      EXIT_GUARDRAIL
    );
  }
  return options.allowedRedirectValidator(candidate);
}

function buildRedirectOptions(options: SafeExternalFetchOptions): SafeExternalFetchOptions {
  const cleaned = stripSensitiveRedirectHeaders(options.headers);
  return {
    ...options,
    ...(cleaned !== undefined ? { headers: cleaned } : {}),
  };
}

function buildFetchInit(options: SafeExternalFetchOptions, signal: AbortSignal): RequestInit {
  return {
    method: 'GET',
    redirect: options.allowedRedirectValidator !== undefined ? 'manual' : 'error',
    signal,
    headers: {
      'user-agent': DEFAULT_USER_AGENT,
      'accept-encoding': 'gzip',
      ...options.headers,
    },
  };
}

async function executeExternalRequest(
  url: URL,
  options: SafeExternalFetchOptions,
  controller: AbortController,
  redirectsLeft: number
): Promise<SafeExternalFetchResult> {
  const records = await assertResolvedDnsPublic(url, options);
  const init = buildFetchInit(options, controller.signal);
  const response =
    options.fetchFn !== undefined
      ? await options.fetchFn(url.toString(), init)
      : await fetchWithPinnedIp(url, init, records[0]!.address);
  const nextUrl = resolveNextRedirectUrl(response, url, options, redirectsLeft);
  if (nextUrl !== null) {
    await response.body?.cancel().catch(() => undefined);
    return executeExternalRequest(
      nextUrl,
      buildRedirectOptions(options),
      controller,
      redirectsLeft - 1
    );
  }
  const body = await readBoundedText(response, options.maxBytes ?? MAX_DOC_HTML_BYTES, controller);
  return { status: response.status, body };
}

function resolveMaxRedirects(options: SafeExternalFetchOptions): number {
  if (options.maxRedirects !== undefined) {
    return options.maxRedirects;
  }
  return options.allowedRedirectValidator !== undefined ? 1 : 0;
}

function createLinkedAbortController(
  timeoutMs: number,
  externalSignal?: AbortSignal
): { readonly controller: AbortController; readonly cleanup: () => void } {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const onExternalAbort = (): void => controller.abort();
  if (externalSignal !== undefined) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }
  return {
    controller,
    cleanup: () => {
      clearTimeout(timer);
      externalSignal?.removeEventListener('abort', onExternalAbort);
    },
  };
}

export async function safeExternalFetch(
  url: URL,
  options: SafeExternalFetchOptions = {}
): Promise<SafeExternalFetchResult> {
  if (options.offlineMode === true) {
    throw new ProxmoxSecurityError(
      'OFFLINE_BLOCKED',
      'External documentation fetch blocked because PROXMOX_OFFLINE=true.',
      EXIT_GUARDRAIL
    );
  }
  const timeoutMs = options.timeoutMs ?? DEFAULT_EXTERNAL_TIMEOUT_MS;
  const linked = createLinkedAbortController(timeoutMs, options.signal);
  try {
    return await executeExternalRequest(
      url,
      options,
      linked.controller,
      resolveMaxRedirects(options)
    );
  } finally {
    linked.cleanup();
  }
}
