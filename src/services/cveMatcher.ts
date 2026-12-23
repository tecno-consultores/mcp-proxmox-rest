// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import {
  MAX_NVD_BYTES,
  assertAllowedNvdUrl,
  safeExternalFetch,
  type SafeExternalFetchOptions,
} from '../security/externalFetch.js';
import { validateTargetUrl } from '../security/ssrfGuard.js';

export type FleetComponentName = 'pve-manager' | 'proxmox-backup-server' | 'qemu' | 'ceph';

export interface DetectedComponent {
  readonly component: FleetComponentName;
  readonly version: string;
}

export interface CveAdvisory {
  readonly cveId: string;
  readonly component: FleetComponentName;
  readonly fixedVersion: string;
  readonly severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  readonly summary: string;
  readonly source: 'offline_catalog' | 'nvd_v2';
}

export interface CveCheckOptions {
  readonly offlineMode?: boolean;
  readonly nvdBaseUrl?: string;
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
    cveId: 'CVE-2024-47866',
    component: 'ceph',
    fixedVersion: '18.2.4',
    severity: 'HIGH',
    summary: 'Ceph RGW/MON authentication handling vulnerability.',
    source: 'offline_catalog',
  },
  {
    cveId: 'CVE-2024-50602',
    component: 'proxmox-backup-server',
    fixedVersion: '3.2.8',
    severity: 'MEDIUM',
    summary: 'PBS datastore parser denial of service in older 3.2 builds.',
    source: 'offline_catalog',
  },
]);

function parseVersionTuple(version: string): readonly [number, number, number] {
  const dashIdx = version.indexOf('-');
  const clean = dashIdx === -1 ? version : version.slice(0, dashIdx);
  const parts = clean.split('.').map((p) => Number.parseInt(p, 10) || 0);
  return [parts[0] ?? 0, parts[1] ?? 0, parts[2] ?? 0];
}

export function isVersionLessThan(detected: string, fixed: string): boolean {
  const [a1, a2, a3] = parseVersionTuple(detected);
  const [b1, b2, b3] = parseVersionTuple(fixed);
  if (a1 !== b1) {
    return a1 < b1;
  }
  if (a2 !== b2) {
    return a2 < b2;
  }
  return a3 < b3;
}

function isAdvisoryMatch(comp: DetectedComponent, adv: CveAdvisory): boolean {
  return adv.component === comp.component && isVersionLessThan(comp.version, adv.fixedVersion);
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

function inferNvdComponent(desc: string): FleetComponentName | null {
  const lower = desc.toLowerCase();
  if (lower.includes('proxmox backup')) return 'proxmox-backup-server';
  if (lower.includes('proxmox')) return 'pve-manager';
  if (lower.includes('qemu')) return 'qemu';
  if (lower.includes('ceph')) return 'ceph';
  return null;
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

function parseNvdVulnerabilityEntry(entry: unknown): CveAdvisory | null {
  const cve = extractCveRecord(entry);
  if (cve === null || typeof cve.id !== 'string' || cve.id === '') {
    return null;
  }
  const summary = extractNvdDescription(cve);
  const component = inferNvdComponent(summary);
  if (component === null) {
    return null;
  }
  return {
    cveId: cve.id,
    component,
    fixedVersion: '999.0.0',
    severity: mapNvdSeverity(cve.severity),
    summary: summary.slice(0, 200),
    source: 'nvd_v2',
  };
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

export function createSafeNvdFetchFn(
  fetchOptions: Pick<
    SafeExternalFetchOptions,
    'offlineMode' | 'fetchFn' | 'dnsLookupFn' | 'timeoutMs'
  > = {}
): NonNullable<CveCheckOptions['fetchNvdFn']> {
  return async (url: string): Promise<readonly CveAdvisory[]> => {
    const safeUrl = assertAllowedNvdUrl(url);
    const res = await safeExternalFetch(safeUrl, {
      ...fetchOptions,
      maxBytes: MAX_NVD_BYTES,
      headers: { accept: 'application/json' },
    });
    if (res.status < 200 || res.status >= 300) {
      return [];
    }
    return parseNvdV2Payload(res.body);
  };
}

async function fetchOptionalNvd(options: CveCheckOptions): Promise<readonly CveAdvisory[]> {
  if (options.offlineMode === true || options.fetchNvdFn === undefined) {
    return [];
  }
  const baseUrl = options.nvdBaseUrl ?? DEFAULT_NVD_URL;
  validateTargetUrl(baseUrl, { offlineMode: false, isExternalFeed: true });
  return options.fetchNvdFn(
    baseUrl,
    AbortSignal.timeout(options.timeoutMs ?? DEFAULT_NVD_TIMEOUT_MS)
  );
}

export async function checkFleetCves(
  components: readonly DetectedComponent[],
  options: CveCheckOptions = {}
): Promise<CveCheckReport> {
  const nvdAdvisories = await fetchOptionalNvd(options);
  const combined = [...OFFLINE_CVE_CATALOG, ...nvdAdvisories];
  return {
    offlineMode: options.offlineMode ?? false,
    checkedComponents: components.length,
    matches: matchAgainstAdvisories(components, combined),
  };
}
