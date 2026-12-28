// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  MAX_NVD_BYTES,
  assertAllowedNvdUrl,
  safeExternalFetch,
  type SafeExternalFetchOptions,
} from '../security/externalFetch.js';
import { validateTargetUrl } from '../security/ssrfGuard.js';

export type FleetComponentName =
  | 'pve-manager'
  | 'proxmox-backup-server'
  | 'proxmox-datacenter-manager'
  | 'qemu'
  | 'qemu-server'
  | 'ceph';

export interface DetectedComponent {
  readonly component: FleetComponentName;
  readonly version: string;
}

export interface CveAdvisory {
  readonly cveId: string;
  readonly component: FleetComponentName;
  readonly fixedVersion: string;
  readonly fixedInclusive?: boolean;
  readonly severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  readonly summary: string;
  readonly source: 'offline_catalog' | 'nvd_v2';
}

export interface CveCheckOptions {
  readonly offlineMode?: boolean;
  readonly nvdBaseUrl?: string;
  readonly nvdApiKey?: string;
  readonly fetchNvdFn?: (url: string, signal: AbortSignal) => Promise<readonly CveAdvisory[]>;
  readonly timeoutMs?: number;
}

export interface CveCheckReport {
  readonly offlineMode: boolean;
  readonly checkedComponents: number;
  readonly matches: readonly (CveAdvisory & { readonly detectedVersion: string })[];
}

const DEFAULT_NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const DEFAULT_NVD_TIMEOUT_MS = 15_000;
const NVD_RESULTS_PER_PAGE = 50;

export const OFFLINE_CVE_CATALOG: readonly CveAdvisory[] = Object.freeze([
  {
    cveId: 'CVE-2024-21545',
    component: 'pve-manager',
    fixedVersion: '8.2.4',
    severity: 'HIGH',
    summary: 'Proxmox VE API permission validation gap in older 8.x builds.',
    source: 'offline_catalog',
  },
  {
    cveId: 'CVE-2024-4467',
    component: 'qemu',
    fixedVersion: '9.0.1',
    severity: 'HIGH',
    summary: 'QEMU virtio/block image parsing vulnerability.',
    source: 'offline_catalog',
  },
  {
    cveId: 'CVE-2024-7409',
    component: 'qemu-server',
    fixedVersion: '8.2.4',
    severity: 'MEDIUM',
    summary: 'QEMU NBD/server connection cleanup DoS in older qemu-server releases.',
    source: 'offline_catalog',
  },
  {
    cveId: 'CVE-2024-39689',
    component: 'proxmox-backup-server',
    fixedVersion: '3.2.7-1',
    severity: 'HIGH',
    summary: 'Proxmox Backup Server authentication & datastore ACL hardening.',
    source: 'offline_catalog',
  },
  {
    cveId: 'CVE-2024-47866',
    component: 'ceph',
    fixedVersion: '18.2.4',
    severity: 'HIGH',
    summary: 'Ceph RGW/MON authentication handling vulnerability.',
    source: 'offline_catalog',
  },
]);

function parseEpoch(raw: string): number {
  const parsed = Number.parseInt(raw, 10);
  return Number.isNaN(parsed) || parsed < 0 ? 0 : parsed;
}

function splitDebianVersion(version: string): {
  readonly epoch: number;
  readonly upstream: string;
  readonly revision: string;
} {
  const trimmed = version.trim();
  const colonIdx = trimmed.indexOf(':');
  const epoch = colonIdx === -1 ? 0 : parseEpoch(trimmed.slice(0, colonIdx));
  const afterEpoch = colonIdx === -1 ? trimmed : trimmed.slice(colonIdx + 1);
  const lastDash = afterEpoch.lastIndexOf('-');
  if (lastDash === -1) {
    return { epoch, upstream: afterEpoch, revision: '' };
  }
  return {
    epoch,
    upstream: afterEpoch.slice(0, lastDash),
    revision: afterEpoch.slice(lastDash + 1),
  };
}

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function dpkgCharOrder(ch: string | undefined): number {
  if (ch === undefined) {
    return 0;
  }
  if (ch === '~') {
    return -1;
  }
  const code = ch.charCodeAt(0);
  return isAsciiLetter(code) ? code : code + 256;
}

function isAsciiDigit(ch: string | undefined): boolean {
  if (ch === undefined) {
    return false;
  }
  const code = ch.charCodeAt(0);
  return code >= 48 && code <= 57;
}

function readNonDigitRun(str: string, start: number): readonly [string, number] {
  let idx = start;
  while (idx < str.length && !isAsciiDigit(str[idx])) {
    idx += 1;
  }
  return [str.slice(start, idx), idx];
}

function readDigitRun(str: string, start: number): readonly [bigint, number] {
  let idx = start;
  while (idx < str.length && isAsciiDigit(str[idx])) {
    idx += 1;
  }
  const slice = str.slice(start, idx);
  return [slice === '' ? 0n : BigInt(slice), idx];
}

function signDiff(diff: number): number {
  return diff < 0 ? -1 : 1;
}

function compareNonDigitRuns(a: string, b: string): number {
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    const diff = dpkgCharOrder(a[i]) - dpkgCharOrder(b[i]);
    if (diff !== 0) {
      return signDiff(diff);
    }
  }
  return 0;
}

function compareBigInt(a: bigint, b: bigint): number {
  if (a === b) {
    return 0;
  }
  return a < b ? -1 : 1;
}

function compareDpkgChunk(a: string, b: string, pos: { ia: number; ib: number }): number {
  const [na, nextIa] = readNonDigitRun(a, pos.ia);
  const [nb, nextIb] = readNonDigitRun(b, pos.ib);
  const nonDigitCmp = compareNonDigitRuns(na, nb);
  if (nonDigitCmp !== 0) {
    return nonDigitCmp;
  }
  const [da, endIa] = readDigitRun(a, nextIa);
  const [db, endIb] = readDigitRun(b, nextIb);
  pos.ia = endIa;
  pos.ib = endIb;
  return compareBigInt(da, db);
}

function compareDpkgPart(a: string, b: string): number {
  const pos = { ia: 0, ib: 0 };
  while (pos.ia < a.length || pos.ib < b.length) {
    const cmp = compareDpkgChunk(a, b, pos);
    if (cmp !== 0) {
      return cmp;
    }
  }
  return 0;
}

function normalizeUpstreamForDpkg(upstream: string): string {
  return /^\d/.test(upstream) ? upstream : '0';
}

export function compareDpkgVersions(aRaw: string, bRaw: string): number {
  const a = splitDebianVersion(aRaw);
  const b = splitDebianVersion(bRaw);
  if (a.epoch !== b.epoch) {
    return a.epoch < b.epoch ? -1 : 1;
  }
  const upCmp = compareDpkgPart(
    normalizeUpstreamForDpkg(a.upstream),
    normalizeUpstreamForDpkg(b.upstream)
  );
  if (upCmp !== 0) {
    return upCmp;
  }
  return compareDpkgPart(a.revision, b.revision);
}

export function isVersionLessThan(detected: string, fixed: string): boolean {
  return compareDpkgVersions(detected, fixed) < 0;
}

function isAdvisoryMatch(comp: DetectedComponent, adv: CveAdvisory): boolean {
  if (adv.component !== comp.component) {
    return false;
  }
  const cmp = compareDpkgVersions(comp.version, adv.fixedVersion);
  return adv.fixedInclusive === true ? cmp <= 0 : cmp < 0;
}

function collectComponentMatches(
  comp: DetectedComponent,
  advisories: readonly CveAdvisory[],
  seen: Set<string>
): Array<CveAdvisory & { readonly detectedVersion: string }> {
  const results: Array<CveAdvisory & { readonly detectedVersion: string }> = [];
  for (const adv of advisories) {
    const key = `${comp.component}:${adv.cveId}`;
    if (isAdvisoryMatch(comp, adv) && !seen.has(key)) {
      seen.add(key);
      results.push({ ...adv, detectedVersion: comp.version });
    }
  }
  return results;
}

function matchAgainstAdvisories(
  components: readonly DetectedComponent[],
  advisories: readonly CveAdvisory[]
): Array<CveAdvisory & { readonly detectedVersion: string }> {
  const seen = new Set<string>();
  return components.flatMap((comp) => collectComponentMatches(comp, advisories, seen));
}

const VALID_SEVERITIES: ReadonlySet<string> = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']);

function mapNvdSeverity(raw: unknown): CveAdvisory['severity'] {
  const upper = typeof raw === 'string' ? raw.toUpperCase() : '';
  return VALID_SEVERITIES.has(upper) ? (upper as CveAdvisory['severity']) : 'MEDIUM';
}

function extractCvssArraySeverity(list: unknown): string | undefined {
  const first = Array.isArray(list) ? (list[0] as Record<string, unknown> | undefined) : undefined;
  const cvssData = first?.cvssData as Record<string, unknown> | undefined;
  return typeof cvssData?.baseSeverity === 'string' ? cvssData.baseSeverity : undefined;
}

const CVSS_METRIC_KEYS = ['cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30'] as const;

function extractNvdV2Severity(cve: Record<string, unknown>): CveAdvisory['severity'] {
  const metrics = cve.metrics as Record<string, unknown> | undefined;
  for (const key of CVSS_METRIC_KEYS) {
    const sev = extractCvssArraySeverity(metrics?.[key]);
    if (sev !== undefined) {
      return mapNvdSeverity(sev);
    }
  }
  return mapNvdSeverity(cve.severity);
}

const NVD_COMPONENT_RULES: readonly (readonly [readonly string[], FleetComponentName])[] = [
  [['datacenter manager', 'proxmox_datacenter_manager'], 'proxmox-datacenter-manager'],
  [['proxmox backup', 'proxmox_backup_server'], 'proxmox-backup-server'],
  [['qemu-server', 'qemu_server'], 'qemu-server'],
  [['proxmox'], 'pve-manager'],
  [['qemu'], 'qemu'],
  [['ceph'], 'ceph'],
];

function inferNvdComponent(text: string): FleetComponentName | null {
  const lower = text.toLowerCase();
  const matched = NVD_COMPONENT_RULES.find(([tokens]) => tokens.some((tok) => lower.includes(tok)));
  return matched?.[1] ?? null;
}

function extractNvdDescription(cve: Record<string, unknown>): string {
  const descs = Array.isArray(cve.descriptions) ? cve.descriptions : [];
  const en = descs.find(
    (d) => d !== null && typeof d === 'object' && (d as Record<string, unknown>).lang === 'en'
  ) as Record<string, unknown> | undefined;
  return typeof en?.value === 'string' ? en.value : '';
}

function extractCveRecord(entry: unknown): Record<string, unknown> | null {
  if (entry === null || typeof entry !== 'object') {
    return null;
  }
  const cve = (entry as Record<string, unknown>).cve;
  return cve !== null && typeof cve === 'object' ? (cve as Record<string, unknown>) : null;
}

interface ExtractedRange {
  readonly fixedVersion: string;
  readonly fixedInclusive: boolean;
  readonly criteriaText: string;
}

function nonEmptyTrimmed(value: unknown): string {
  return typeof value === 'string' ? value.trim() : '';
}

function extractRangeFromMatch(match: Record<string, unknown>): ExtractedRange | null {
  if (match.vulnerable === false) {
    return null;
  }
  const criteriaText = nonEmptyTrimmed(match.criteria);
  const excl = nonEmptyTrimmed(match.versionEndExcluding);
  if (excl !== '') {
    return { fixedVersion: excl, fixedInclusive: false, criteriaText };
  }
  const incl = nonEmptyTrimmed(match.versionEndIncluding);
  return incl !== '' ? { fixedVersion: incl, fixedInclusive: true, criteriaText } : null;
}

function extractNodeCpeMatches(node: unknown): readonly Record<string, unknown>[] {
  const matches = (node as Record<string, unknown> | null)?.cpeMatch;
  if (!Array.isArray(matches)) {
    return [];
  }
  return matches.filter((m): m is Record<string, unknown> => m !== null && typeof m === 'object');
}

function extractConfigCpeMatches(cfg: unknown): readonly Record<string, unknown>[] {
  const nodes = (cfg as Record<string, unknown> | null)?.nodes;
  if (!Array.isArray(nodes)) {
    return [];
  }
  return nodes.flatMap(extractNodeCpeMatches);
}

function collectCpeMatches(configurations: unknown): readonly Record<string, unknown>[] {
  return Array.isArray(configurations) ? configurations.flatMap(extractConfigCpeMatches) : [];
}

function extractNvdVersionRange(cve: Record<string, unknown>): ExtractedRange | null {
  for (const match of collectCpeMatches(cve.configurations)) {
    const extracted = extractRangeFromMatch(match);
    if (extracted !== null) {
      return extracted;
    }
  }
  return null;
}

function extractValidCveId(cve: Record<string, unknown> | null): string | null {
  return cve !== null && typeof cve.id === 'string' && cve.id !== '' ? cve.id : null;
}

function buildNvdAdvisory(
  cve: Record<string, unknown>,
  cveId: string,
  range: ExtractedRange
): CveAdvisory | null {
  const summary = extractNvdDescription(cve);
  const component = inferNvdComponent(`${range.criteriaText} ${summary}`);
  if (component === null) {
    return null;
  }
  return {
    cveId,
    component,
    fixedVersion: range.fixedVersion,
    ...(range.fixedInclusive ? { fixedInclusive: true } : {}),
    severity: extractNvdV2Severity(cve),
    summary: summary.slice(0, 200),
    source: 'nvd_v2',
  };
}

function parseNvdVulnerabilityEntry(entry: unknown): CveAdvisory | null {
  const cve = extractCveRecord(entry);
  const cveId = extractValidCveId(cve);
  if (cve === null || cveId === null) {
    return null;
  }
  const range = extractNvdVersionRange(cve);
  return range === null ? null : buildNvdAdvisory(cve, cveId, range);
}

export function parseNvdV2Payload(bodyText: string): readonly CveAdvisory[] {
  try {
    const parsed = JSON.parse(bodyText) as Record<string, unknown>;
    const vulns = Array.isArray(parsed.vulnerabilities) ? parsed.vulnerabilities : [];
    return vulns.map(parseNvdVulnerabilityEntry).filter((a): a is CveAdvisory => a !== null);
  } catch {
    return [];
  }
}

export interface SafeNvdFetchOptions extends Pick<
  SafeExternalFetchOptions,
  'offlineMode' | 'fetchFn' | 'dnsLookupFn' | 'timeoutMs'
> {
  readonly nvdApiKey?: string;
}

function buildNvdRequestHeaders(nvdApiKey?: string): Record<string, string> {
  const trimmedKey = nvdApiKey?.trim() ?? '';
  return {
    accept: 'application/json',
    ...(trimmedKey !== '' ? { apiKey: trimmedKey } : {}),
  };
}

function isSuccessHttpStatus(status: number): boolean {
  return status >= 200 && status < 300;
}

export function createSafeNvdFetchFn(
  fetchOptions: SafeNvdFetchOptions = {}
): NonNullable<CveCheckOptions['fetchNvdFn']> {
  const { nvdApiKey, ...extOpts } = fetchOptions;
  const headers = buildNvdRequestHeaders(nvdApiKey);
  return async (url: string, signal: AbortSignal): Promise<readonly CveAdvisory[]> => {
    const safeUrl = assertAllowedNvdUrl(url);
    const res = await safeExternalFetch(safeUrl, {
      ...extOpts,
      maxBytes: MAX_NVD_BYTES,
      headers,
      signal,
    });
    return isSuccessHttpStatus(res.status) ? parseNvdV2Payload(res.body) : [];
  };
}

const KEYWORD_PRIORITY: readonly (readonly [FleetComponentName, string])[] = [
  ['proxmox-backup-server', 'proxmox backup server'],
  ['pve-manager', 'proxmox'],
  ['qemu', 'qemu'],
  ['qemu-server', 'qemu'],
  ['ceph', 'ceph'],
];

function buildKeywordQuery(components: readonly DetectedComponent[]): string {
  const names = new Set(components.map((c) => c.component));
  const hit = KEYWORD_PRIORITY.find(([comp]) => names.has(comp));
  return hit?.[1] ?? 'proxmox';
}

function buildFilteredNvdUrl(baseUrl: string, components: readonly DetectedComponent[]): string {
  const parsed = validateTargetUrl(baseUrl, { offlineMode: false, isExternalFeed: true });
  if (!parsed.searchParams.has('keywordSearch') && !parsed.searchParams.has('cpeName')) {
    parsed.searchParams.set('keywordSearch', buildKeywordQuery(components));
  }
  if (!parsed.searchParams.has('resultsPerPage')) {
    parsed.searchParams.set('resultsPerPage', String(NVD_RESULTS_PER_PAGE));
  }
  return parsed.toString();
}

async function fetchOptionalNvd(
  components: readonly DetectedComponent[],
  options: CveCheckOptions
): Promise<readonly CveAdvisory[]> {
  if (options.offlineMode === true || options.fetchNvdFn === undefined) {
    return [];
  }
  const baseUrl = options.nvdBaseUrl ?? DEFAULT_NVD_URL;
  const queryUrl = buildFilteredNvdUrl(baseUrl, components);
  return options.fetchNvdFn(
    queryUrl,
    AbortSignal.timeout(options.timeoutMs ?? DEFAULT_NVD_TIMEOUT_MS)
  );
}

export async function checkFleetCves(
  components: readonly DetectedComponent[],
  options: CveCheckOptions = {}
): Promise<CveCheckReport> {
  const nvdAdvisories = await fetchOptionalNvd(components, options);
  const combined = [...OFFLINE_CVE_CATALOG, ...nvdAdvisories];
  return {
    offlineMode: options.offlineMode ?? false,
    checkedComponents: components.length,
    matches: matchAgainstAdvisories(components, combined),
  };
}
