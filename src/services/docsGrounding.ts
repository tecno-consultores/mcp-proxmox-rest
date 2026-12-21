// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import {
  DEFAULT_EXTERNAL_TIMEOUT_MS,
  MAX_APIDOC_BYTES,
  MAX_DOC_HTML_BYTES,
  PBS_DOCS_ORIGIN,
  PVE_DOCS_ORIGIN,
  assertAllowedApiDocUrl,
  assertAllowedProxmoxDocUrl,
  safeExternalFetch,
  type DnsLookupAllFn,
} from '../security/externalFetch.js';

export type ProxmoxDocProduct = 'pve' | 'pbs';
export type ProxmoxDocProductFilter = 'all' | ProxmoxDocProduct;
export type ProxmoxDocKind = 'api' | 'guide';
export type ProxmoxDocKindFilter = 'all' | ProxmoxDocKind;
export type ProxmoxDocSource = 'live' | 'cache' | 'local_node' | 'offline_fallback';

export interface ProxmoxApiMethodDoc {
  readonly method: string;
  readonly name: string;
  readonly description: string;
  readonly allowtoken?: boolean;
  readonly permissions?: unknown;
  readonly parameters?: unknown;
  readonly returns?: unknown;
}

export interface ProxmoxDocEntry {
  readonly product: ProxmoxDocProduct;
  readonly kind: ProxmoxDocKind;
  readonly id: string;
  readonly title: string;
  readonly path: string;
  readonly url: string;
  readonly summary: string;
  readonly methods: readonly string[];
  readonly methodDetails?: Readonly<Record<string, ProxmoxApiMethodDoc>>;
}

export interface DocsGroundingDeps {
  readonly fetchFn?: typeof fetch;
  readonly dnsLookupFn?: DnsLookupAllFn;
  readonly localSchemaFetcher?: () => Promise<string>;
  readonly nowMs?: () => number;
}

export interface SearchProxmoxDocsParams {
  readonly query: string;
  readonly product?: ProxmoxDocProductFilter;
  readonly kind?: ProxmoxDocKindFilter;
  readonly method?: string;
  readonly targetId?: string;
  readonly maxResults?: number;
  readonly offline?: boolean;
}

export interface GetProxmoxDocTopicParams {
  readonly docPathOrUrl: string;
  readonly product?: ProxmoxDocProduct;
  readonly method?: string;
  readonly maxCharacters?: number;
  readonly targetId?: string;
  readonly offline?: boolean;
}

export const DOCS_INDEX_TTL_MS = 24 * 60 * 60 * 1000;
export const DOCS_NEGATIVE_TTL_MS = 5 * 60 * 1000;

function apiDeepLink(product: ProxmoxDocProduct, apiPath: string): string {
  const base =
    product === 'pbs'
      ? `${PBS_DOCS_ORIGIN}/docs/api-viewer/index.html`
      : `${PVE_DOCS_ORIGIN}/pve-docs/api-viewer/index.html`;
  return `${base}#${apiPath}`;
}

export const OFFICIAL_GUIDE_CATALOG: readonly ProxmoxDocEntry[] = Object.freeze([
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pvecm',
    title: 'Cluster Manager (Corosync & Quorum)',
    path: '/pve-docs/chapter-pvecm.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pvecm.html`,
    summary: 'Proxmox VE Corosync cluster creation, quorum, rings, QDevice, and node removal.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pveceph',
    title: 'Deploy Hyper-Converged Ceph Cluster',
    path: '/pve-docs/chapter-pveceph.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pveceph.html`,
    summary: 'Proxmox VE Ceph MON, MGR, OSD, pools, PG autoscaler, and CephFS management.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pvesm',
    title: 'Proxmox VE Storage (ZFS, LVM-Thin, Ceph, NFS)',
    path: '/pve-docs/chapter-pvesm.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pvesm.html`,
    summary: 'Storage backends, ZFS pools, LVM-thin, directory, NFS/iSCSI, and PBS integration.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-ha-manager',
    title: 'High Availability (HA Manager & Fencing)',
    path: '/pve-docs/chapter-ha-manager.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-ha-manager.html`,
    summary: 'HA groups, watchdog fencing, failover recovery, and N+1 capacity planning.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pvesdn',
    title: 'Software-Defined Network (SDN, VXLAN, EVPN, VLAN)',
    path: '/pve-docs/chapter-pvesdn.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pvesdn.html`,
    summary: 'SDN zones, VNets, subnets, BGP/EVPN controllers, and VLAN isolation.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pve-firewall',
    title: 'Proxmox VE Firewall',
    path: '/pve-docs/chapter-pve-firewall.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pve-firewall.html`,
    summary: 'Datacenter, node, and guest firewall rules, security groups, and nftables.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-qm',
    title: 'QEMU/KVM Virtual Machines (VirtIO, EFI, Live Migration)',
    path: '/pve-docs/chapter-qm.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-qm.html`,
    summary: 'QEMU VM hardware, VirtIO SCSI, OVMF/TPM, cloud-init, snapshots, and migration.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pct',
    title: 'Proxmox Container Toolkit (LXC)',
    path: '/pve-docs/chapter-pct.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pct.html`,
    summary: 'Unprivileged LXC containers, mount points, nesting, backups, and templates.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-vzdump',
    title: 'Backup and Restore (vzdump & PBS)',
    path: '/pve-docs/chapter-vzdump.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-vzdump.html`,
    summary: 'Scheduled VM/LXC backups, snapshot mode, retention pruning, and PBS client.',
    methods: [],
  },
  {
    product: 'pve',
    kind: 'guide',
    id: 'pve:guide:chapter-pveum',
    title: 'User Management, RBAC & API Tokens',
    path: '/pve-docs/chapter-pveum.html',
    url: `${PVE_DOCS_ORIGIN}/pve-docs/chapter-pveum.html`,
    summary: 'Realms, OIDC/LDAP, TFA, privilege separation, and PVEAPIToken ACLs.',
    methods: [],
  },
  {
    product: 'pbs',
    kind: 'guide',
    id: 'pbs:guide:maintenance',
    title: 'PBS Datastore Maintenance (Verify, Prune & GC)',
    path: '/docs/maintenance.html',
    url: `${PBS_DOCS_ORIGIN}/docs/maintenance.html`,
    summary: 'Proxmox Backup Server verification jobs, prune schedules, and garbage collection.',
    methods: [],
  },
  {
    product: 'pbs',
    kind: 'guide',
    id: 'pbs:guide:pve-integration',
    title: 'Proxmox VE to PBS Integration',
    path: '/docs/pve-integration.html',
    url: `${PBS_DOCS_ORIGIN}/docs/pve-integration.html`,
    summary: 'Adding PBS datastores to PVE, client encryption keys, and TLS fingerprints.',
    methods: [],
  },
  {
    product: 'pbs',
    kind: 'guide',
    id: 'pbs:guide:managing-remotes',
    title: 'PBS Remotes & Sync Jobs',
    path: '/docs/managing-remotes.html',
    url: `${PBS_DOCS_ORIGIN}/docs/managing-remotes.html`,
    summary: 'Off-site PBS remote synchronization, namespaces, and immutable backup copies.',
    methods: [],
  },
]);

function offlineApiEntry(
  product: ProxmoxDocProduct,
  apiPath: string,
  methods: readonly string[],
  summary: string
): ProxmoxDocEntry {
  const details: Record<string, ProxmoxApiMethodDoc> = {};
  for (const verb of methods) {
    details[verb] = { method: verb, name: verb.toLowerCase(), description: summary };
  }
  return {
    product,
    kind: 'api',
    id: `${product}:${apiPath}`,
    title: apiPath,
    path: apiPath,
    url: apiDeepLink(product, apiPath),
    summary,
    methods,
    methodDetails: details,
  };
}

export const OFFLINE_PROXMOX_API_INDEX: readonly ProxmoxDocEntry[] = Object.freeze([
  offlineApiEntry('pve', '/cluster/status', ['GET'], 'Get cluster status and Corosync quorum.'),
  offlineApiEntry(
    'pve',
    '/cluster/resources',
    ['GET'],
    'List cluster VMs, LXC, storage, and nodes.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/status',
    ['GET'],
    'Read node CPU, RAM, kernel, and uptime.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/qemu/{vmid}/config',
    ['GET', 'POST', 'PUT'],
    'Get or update QEMU virtual machine hardware and cloud-init configuration.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/qemu/{vmid}/snapshot',
    ['GET', 'POST'],
    'List or create QEMU VM snapshots.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/qemu/{vmid}/migrate',
    ['GET', 'POST'],
    'Check preconditions or live-migrate a QEMU virtual machine to another cluster node.'
  ),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/lxc/{vmid}/config',
    ['GET', 'PUT'],
    'Get or update LXC container configuration.'
  ),
  offlineApiEntry('pve', '/nodes/{node}/ceph/status', ['GET'], 'Read Ceph cluster health and PGs.'),
  offlineApiEntry('pve', '/nodes/{node}/disks/zfs', ['GET', 'POST'], 'List or create ZFS pools.'),
  offlineApiEntry('pve', '/nodes/{node}/vzdump', ['POST'], 'Create backup job (vzdump / PBS).'),
  offlineApiEntry(
    'pve',
    '/nodes/{node}/apt/versions',
    ['GET'],
    'Get installed package versions for PVE, QEMU, Ceph, and kernel.'
  ),
  offlineApiEntry('pbs', '/admin/datastore', ['GET'], 'List Proxmox Backup Server datastores.'),
  offlineApiEntry(
    'pbs',
    '/admin/datastore/{store}/status',
    ['GET'],
    'Read PBS datastore disk usage, deduplication ratio, and backup counts.'
  ),
  offlineApiEntry(
    'pbs',
    '/admin/verify',
    ['GET', 'POST'],
    'List or trigger PBS datastore verification jobs.'
  ),
]);

interface CacheBucket {
  readonly fetchedAtMs: number;
  readonly source: 'live' | 'local_node';
  readonly items: readonly ProxmoxDocEntry[];
}

export interface LoadedApiIndex {
  readonly source: ProxmoxDocSource;
  readonly items: readonly ProxmoxDocEntry[];
}

export class ProxmoxDocsCache {
  private readonly entries = new Map<string, CacheBucket>();
  private readonly failures = new Map<string, number>();
  private readonly inFlight = new Map<string, Promise<LoadedApiIndex>>();

  public get(key: string, nowMs: number = Date.now()): CacheBucket | null {
    const bucket = this.entries.get(key);
    if (bucket === undefined) {
      return null;
    }
    return nowMs - bucket.fetchedAtMs < DOCS_INDEX_TTL_MS ? bucket : null;
  }

  public set(
    key: string,
    items: readonly ProxmoxDocEntry[],
    source: 'live' | 'local_node',
    nowMs: number = Date.now()
  ): void {
    this.entries.set(key, { fetchedAtMs: nowMs, source, items });
    this.failures.delete(key);
  }

  public isInNegativeCooldown(key: string, nowMs: number = Date.now()): boolean {
    const failedAt = this.failures.get(key);
    return failedAt !== undefined && nowMs - failedAt < DOCS_NEGATIVE_TTL_MS;
  }

  public recordFailure(key: string, nowMs: number = Date.now()): void {
    this.failures.set(key, nowMs);
  }

  public runInFlight(key: string, loader: () => Promise<LoadedApiIndex>): Promise<LoadedApiIndex> {
    const existing = this.inFlight.get(key);
    if (existing !== undefined) {
      return existing;
    }
    const task = loader().finally(() => {
      this.inFlight.delete(key);
    });
    this.inFlight.set(key, task);
    return task;
  }
}

function findSchemaArrayStart(rawJs: string): number {
  const markerIdx = rawJs.indexOf('apiSchema');
  if (markerIdx === -1) {
    return -1;
  }
  const eqIdx = rawJs.indexOf('=', markerIdx + 9);
  if (eqIdx === -1) {
    return -1;
  }
  return rawJs.indexOf('[', eqIdx + 1);
}

interface ScanState {
  depth: number;
  inString: boolean;
  escaped: boolean;
}

function advanceStringChar(ch: string, state: ScanState): void {
  if (state.escaped) {
    state.escaped = false;
    return;
  }
  if (ch === '\\') {
    state.escaped = true;
    return;
  }
  if (ch === '"') {
    state.inString = false;
  }
}

function advanceBracketChar(ch: string, state: ScanState): void {
  if (ch === '"') {
    state.inString = true;
  } else if (ch === '[') {
    state.depth += 1;
  } else if (ch === ']') {
    state.depth -= 1;
  }
}

function advanceScanChar(ch: string, state: ScanState): boolean {
  if (state.inString) {
    advanceStringChar(ch, state);
    return false;
  }
  advanceBracketChar(ch, state);
  return state.depth === 0;
}

function findMatchingArrayEnd(rawJs: string, startIdx: number): number {
  const state: ScanState = { depth: 0, inString: false, escaped: false };
  for (let i = startIdx; i < rawJs.length; i += 1) {
    if (advanceScanChar(rawJs[i] ?? '', state)) {
      return i;
    }
  }
  return -1;
}

function locateSchemaBounds(rawJs: string): readonly [number, number] {
  const startIdx = findSchemaArrayStart(rawJs);
  const endIdx = startIdx >= 0 ? findMatchingArrayEnd(rawJs, startIdx) : -1;
  if (startIdx < 0 || endIdx < 0) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Could not locate balanced apiSchema JSON array in apidoc.js.',
      EXIT_CONFIG
    );
  }
  return [startIdx, endIdx];
}

export function extractApiSchemaJson(rawJs: string): unknown[] {
  const [startIdx, endIdx] = locateSchemaBounds(rawJs);
  try {
    return JSON.parse(rawJs.slice(startIdx, endIdx + 1)) as unknown[];
  } catch {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Malformed JSON payload inside Proxmox apiSchema.',
      EXIT_CONFIG
    );
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function toStringField(record: Record<string, unknown>, key: string): string {
  const val = record[key];
  return typeof val === 'string' ? val.trim() : '';
}

function pickMethodExtras(raw: Record<string, unknown>): Partial<ProxmoxApiMethodDoc> {
  return {
    ...(raw.permissions !== undefined ? { permissions: raw.permissions } : {}),
    ...(raw.parameters !== undefined ? { parameters: raw.parameters } : {}),
    ...(raw.returns !== undefined ? { returns: raw.returns } : {}),
  };
}

function parseMethodDoc(verb: string, raw: Record<string, unknown>): ProxmoxApiMethodDoc {
  return {
    method: verb.toUpperCase(),
    name: toStringField(raw, 'name') || verb.toLowerCase(),
    description: toStringField(raw, 'description'),
    ...(raw.allowtoken !== undefined ? { allowtoken: Boolean(raw.allowtoken) } : {}),
    ...pickMethodExtras(raw),
  };
}

function extractMethodDetails(
  info: Record<string, unknown>
): Readonly<Record<string, ProxmoxApiMethodDoc>> {
  const details: Record<string, ProxmoxApiMethodDoc> = {};
  for (const [verb, meta] of Object.entries(info)) {
    const rec = asRecord(meta);
    if (rec !== null) {
      const upper = verb.toUpperCase();
      details[upper] = parseMethodDoc(upper, rec);
    }
  }
  return details;
}

function buildApiSummary(
  apiPath: string,
  methods: readonly string[],
  details: Readonly<Record<string, ProxmoxApiMethodDoc>>
): string {
  const firstDesc = methods.map((m) => details[m]?.description ?? '').find((d) => d.length > 0);
  return firstDesc ?? `${methods.join('/')} ${apiPath}`;
}

function toApiEntryFromNode(
  node: Record<string, unknown>,
  product: ProxmoxDocProduct
): ProxmoxDocEntry | null {
  const apiPath = toStringField(node, 'path');
  const info = asRecord(node.info);
  if (apiPath === '' || info === null) {
    return null;
  }
  const details = extractMethodDetails(info);
  const methods = Object.keys(details);
  if (methods.length === 0) {
    return null;
  }
  return {
    product,
    kind: 'api',
    id: `${product}:${apiPath}`,
    title: apiPath,
    path: apiPath,
    url: apiDeepLink(product, apiPath),
    summary: buildApiSummary(apiPath, methods, details),
    methods,
    methodDetails: details,
  };
}

function visitSchemaNode(
  rawNode: unknown,
  product: ProxmoxDocProduct,
  acc: ProxmoxDocEntry[]
): void {
  const rec = asRecord(rawNode);
  if (rec === null) {
    return;
  }
  const entry = toApiEntryFromNode(rec, product);
  if (entry !== null) {
    acc.push(entry);
  }
  if (Array.isArray(rec.children)) {
    walkSchemaNodes(rec.children, product, acc);
  }
}

function walkSchemaNodes(
  nodes: readonly unknown[],
  product: ProxmoxDocProduct,
  acc: ProxmoxDocEntry[]
): void {
  for (const rawNode of nodes) {
    visitSchemaNode(rawNode, product, acc);
  }
}

export function parseProxmoxApiDocJs(rawJs: string, product: ProxmoxDocProduct): ProxmoxDocEntry[] {
  const roots = extractApiSchemaJson(rawJs);
  const entries: ProxmoxDocEntry[] = [];
  walkSchemaNodes(roots, product, entries);
  return entries;
}

function offlineApiForProduct(product: ProxmoxDocProduct): readonly ProxmoxDocEntry[] {
  return OFFLINE_PROXMOX_API_INDEX.filter((e) => e.product === product);
}

async function fetchLocalPveSchema(deps: DocsGroundingDeps): Promise<readonly ProxmoxDocEntry[]> {
  if (deps.localSchemaFetcher === undefined) {
    return [];
  }
  try {
    const rawJs = await deps.localSchemaFetcher();
    return parseProxmoxApiDocJs(rawJs, 'pve');
  } catch {
    return [];
  }
}

async function fetchPublicApiSchema(
  product: ProxmoxDocProduct,
  deps: DocsGroundingDeps
): Promise<readonly ProxmoxDocEntry[]> {
  try {
    const url = assertAllowedApiDocUrl(product);
    const res = await safeExternalFetch(url, {
      timeoutMs: DEFAULT_EXTERNAL_TIMEOUT_MS,
      maxBytes: MAX_APIDOC_BYTES,
      ...(deps.fetchFn ? { fetchFn: deps.fetchFn } : {}),
      ...(deps.dnsLookupFn ? { dnsLookupFn: deps.dnsLookupFn } : {}),
    });
    return res.status === 200 ? parseProxmoxApiDocJs(res.body, product) : [];
  } catch {
    return [];
  }
}

function buildCacheKey(product: ProxmoxDocProduct, targetId?: string): string {
  return product === 'pve' && targetId !== undefined && targetId !== ''
    ? `local:${targetId}`
    : product;
}

async function loadFromLocalOrFallback(
  cache: ProxmoxDocsCache,
  cacheKey: string,
  product: ProxmoxDocProduct,
  deps: DocsGroundingDeps
): Promise<LoadedApiIndex> {
  const now = deps.nowMs?.() ?? Date.now();
  const local = product === 'pve' ? await fetchLocalPveSchema(deps) : [];
  if (local.length > 0) {
    cache.set(cacheKey, local, 'local_node', now);
    return { source: 'local_node', items: local };
  }
  return { source: 'offline_fallback', items: offlineApiForProduct(product) };
}

async function fetchAndCachePublicSchema(
  cache: ProxmoxDocsCache,
  cacheKey: string,
  product: ProxmoxDocProduct,
  deps: DocsGroundingDeps
): Promise<LoadedApiIndex> {
  const now = deps.nowMs?.() ?? Date.now();
  const live = await fetchPublicApiSchema(product, deps);
  if (live.length > 0) {
    cache.set(cacheKey, live, 'live', now);
    return { source: 'live', items: live };
  }
  cache.recordFailure(cacheKey, now);
  return { source: 'offline_fallback', items: offlineApiForProduct(product) };
}

function shouldPreferLocalPve(
  product: ProxmoxDocProduct,
  offline: boolean,
  targetId: string | undefined,
  deps: DocsGroundingDeps
): boolean {
  if (product !== 'pve' || deps.localSchemaFetcher === undefined) {
    return false;
  }
  return offline || (targetId !== undefined && targetId !== '');
}

function loadUncachedApiIndex(
  cache: ProxmoxDocsCache,
  key: string,
  product: ProxmoxDocProduct,
  ctx: {
    readonly preferLocal: boolean;
    readonly offline: boolean;
    readonly now: number;
    readonly deps: DocsGroundingDeps;
  }
): Promise<LoadedApiIndex> {
  if (ctx.preferLocal) {
    return cache.runInFlight(key, () => loadFromLocalOrFallback(cache, key, product, ctx.deps));
  }
  if (ctx.offline || cache.isInNegativeCooldown(key, ctx.now)) {
    return Promise.resolve({ source: 'offline_fallback', items: offlineApiForProduct(product) });
  }
  return cache.runInFlight(key, () => fetchAndCachePublicSchema(cache, key, product, ctx.deps));
}

function resolveApiCacheKey(
  product: ProxmoxDocProduct,
  preferLocal: boolean,
  targetId?: string
): string {
  return buildCacheKey(product, preferLocal ? (targetId ?? 'default') : undefined);
}

async function loadApiIndexForProduct(
  cache: ProxmoxDocsCache,
  product: ProxmoxDocProduct,
  opts: { readonly offline: boolean; readonly targetId?: string },
  deps: DocsGroundingDeps
): Promise<LoadedApiIndex> {
  const now = deps.nowMs?.() ?? Date.now();
  const preferLocal = shouldPreferLocalPve(product, opts.offline, opts.targetId, deps);
  const key = resolveApiCacheKey(product, preferLocal, opts.targetId);
  const cached = cache.get(key, now);
  if (cached !== null) {
    return { source: 'cache', items: cached.items };
  }
  return loadUncachedApiIndex(cache, key, product, {
    preferLocal,
    offline: opts.offline,
    now,
    deps,
  });
}

function pickSourcePriority(sources: readonly ProxmoxDocSource[]): ProxmoxDocSource {
  const order: readonly ProxmoxDocSource[] = ['local_node', 'live', 'cache', 'offline_fallback'];
  return order.find((s) => sources.includes(s)) ?? 'offline_fallback';
}

function scoreTitleMatch(titleLower: string, pathLower: string, queryLower: string): number {
  if (titleLower === queryLower || pathLower === queryLower) {
    return 100;
  }
  return titleLower.startsWith(queryLower) || pathLower.startsWith(queryLower) ? 60 : 0;
}

function scoreTokenHits(pathLower: string, hay: string, tokens: readonly string[]): number {
  let score = 0;
  for (const token of tokens) {
    if (!hay.includes(token)) {
      continue;
    }
    score += pathLower.includes(token) ? 20 : 10;
  }
  return score;
}

function scoreEntry(entry: ProxmoxDocEntry, queryLower: string, tokens: readonly string[]): number {
  const titleLower = entry.title.toLowerCase();
  const pathLower = entry.path.toLowerCase();
  const hay = `${titleLower} ${pathLower} ${entry.product} ${entry.methods.join(' ').toLowerCase()} ${entry.summary.toLowerCase()}`;
  return (
    scoreTitleMatch(titleLower, pathLower, queryLower) + scoreTokenHits(pathLower, hay, tokens)
  );
}

function matchesEntryFilters(
  entry: ProxmoxDocEntry,
  kind: ProxmoxDocKindFilter,
  methodUpper: string | undefined
): boolean {
  if (kind !== 'all' && entry.kind !== kind) {
    return false;
  }
  if (methodUpper !== undefined && !entry.methods.includes(methodUpper)) {
    return false;
  }
  return true;
}

function formatSearchItem(entry: ProxmoxDocEntry): Record<string, unknown> {
  return {
    product: entry.product,
    kind: entry.kind,
    id: entry.id,
    title: entry.title,
    path: entry.path,
    methods: [...entry.methods],
    url: entry.url,
    summary: entry.summary,
  };
}

function resolveProducts(filter: ProxmoxDocProductFilter): readonly ProxmoxDocProduct[] {
  return filter === 'all' ? ['pve', 'pbs'] : [filter];
}

interface NormalizedSearchQuery {
  readonly cleanQuery: string;
  readonly productFilter: ProxmoxDocProductFilter;
  readonly kindFilter: ProxmoxDocKindFilter;
  readonly methodUpper?: string;
  readonly maxResults: number;
  readonly loadOpts: { readonly offline: boolean; readonly targetId?: string };
}

function assertNonEmptyQuery(raw: string): string {
  const clean = raw.trim();
  if (clean === '') {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'Documentation search query must be a non-empty string.',
      EXIT_CONFIG
    );
  }
  return clean;
}

function normalizeOptionalMethod(raw: string | undefined): string | undefined {
  const clean = raw?.trim().toUpperCase();
  return clean !== undefined && clean !== '' ? clean : undefined;
}

function buildLoadOpts(params: { readonly offline?: boolean; readonly targetId?: string }) {
  return {
    offline: params.offline === true,
    ...(params.targetId ? { targetId: params.targetId } : {}),
  };
}

function normalizeSearchParams(params: SearchProxmoxDocsParams): NormalizedSearchQuery {
  const methodUpper = normalizeOptionalMethod(params.method);
  return {
    cleanQuery: assertNonEmptyQuery(params.query),
    productFilter: params.product ?? 'all',
    kindFilter: params.kind ?? 'all',
    ...(methodUpper !== undefined ? { methodUpper } : {}),
    maxResults: Math.min(Math.max(1, params.maxResults ?? 5), 10),
    loadOpts: buildLoadOpts(params),
  };
}

function rankEntries(
  combined: readonly ProxmoxDocEntry[],
  norm: NormalizedSearchQuery
): Record<string, unknown>[] {
  const queryLower = norm.cleanQuery.toLowerCase();
  const tokens = queryLower.split(/\s+/).filter((t) => t.length > 0);
  return combined
    .filter((entry) => matchesEntryFilters(entry, norm.kindFilter, norm.methodUpper))
    .map((entry) => ({ entry, score: scoreEntry(entry, queryLower, tokens) }))
    .filter((x) => x.score > 0)
    .toSorted((a, b) => b.score - a.score)
    .slice(0, norm.maxResults)
    .map((x) => formatSearchItem(x.entry));
}

export async function searchProxmoxDocs(
  cache: ProxmoxDocsCache,
  params: SearchProxmoxDocsParams,
  deps: DocsGroundingDeps = {}
): Promise<Record<string, unknown>> {
  const norm = normalizeSearchParams(params);
  const products = resolveProducts(norm.productFilter);
  const loaded = await Promise.all(
    products.map((p) => loadApiIndexForProduct(cache, p, norm.loadOpts, deps))
  );
  const guides = OFFICIAL_GUIDE_CATALOG.filter((g) => products.includes(g.product));
  const ranked = rankEntries([...loaded.flatMap((l) => l.items), ...guides], norm);
  return {
    query: norm.cleanQuery,
    product: norm.productFilter,
    kind: norm.kindFilter,
    source: pickSourcePriority(loaded.map((l) => l.source)),
    total_returned: ranked.length,
    results: ranked,
  };
}

function stripPairedHtmlBlock(text: string, tagName: string): string {
  const openToken = `<${tagName}`;
  const closeToken = `</${tagName}>`;
  let out = text;
  while (true) {
    const lower = out.toLowerCase();
    const start = lower.indexOf(openToken);
    if (start === -1) {
      return out;
    }
    const end = lower.indexOf(closeToken, start);
    if (end === -1) {
      return out.slice(0, start);
    }
    out = `${out.slice(0, start)} ${out.slice(end + closeToken.length)}`;
  }
}

function stripAllHtmlTags(html: string): string {
  const parts: string[] = [];
  let inTag = false;
  for (const ch of html) {
    if (ch === '<') {
      inTag = true;
      parts.push(' ');
    } else if (ch === '>') {
      inTag = false;
    } else if (!inTag) {
      parts.push(ch);
    }
  }
  return parts.join('');
}

function decodeBasicHtmlEntities(text: string): string {
  return text
    .replaceAll('&nbsp;', ' ')
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'");
}

function looksLikeHtmlDocument(raw: string): boolean {
  const head = raw.trimStart().slice(0, 64).toLowerCase();
  return head.startsWith('<!doctype html') || head.startsWith('<html') || head.includes('<head');
}

export function extractReadableDocText(rawBody: string): string {
  if (!looksLikeHtmlDocument(rawBody)) {
    return rawBody;
  }
  let cleaned = stripPairedHtmlBlock(rawBody, 'head');
  cleaned = stripPairedHtmlBlock(cleaned, 'script');
  cleaned = stripPairedHtmlBlock(cleaned, 'style');
  cleaned = cleaned.replaceAll('</p>', '\n').replaceAll('</div>', '\n').replaceAll('</li>', '\n');
  const decoded = decodeBasicHtmlEntities(stripAllHtmlTags(cleaned));
  return decoded
    .split(/\r?\n/)
    .map((line) => line.replace(/[ \t]+/g, ' ').trim())
    .filter((line) => line.length > 0)
    .join('\n');
}

interface ParsedApiTarget {
  readonly product: ProxmoxDocProduct;
  readonly apiPath: string;
}

function parsePrefixedApiTarget(trimmed: string): ParsedApiTarget | null {
  if (trimmed.startsWith('pve:/')) {
    return { product: 'pve', apiPath: trimmed.slice(4) };
  }
  if (trimmed.startsWith('pbs:/')) {
    return { product: 'pbs', apiPath: trimmed.slice(4) };
  }
  return null;
}

function parseDeepLinkApiTarget(trimmed: string): ParsedApiTarget | null {
  if (!trimmed.includes('/api-viewer/') || !trimmed.includes('#/')) {
    return null;
  }
  const hashIdx = trimmed.indexOf('#/');
  const product: ProxmoxDocProduct = trimmed.includes('pbs.proxmox.com') ? 'pbs' : 'pve';
  return { product, apiPath: trimmed.slice(hashIdx + 1) };
}

function isHtmlGuidePath(trimmed: string): boolean {
  return (
    trimmed.startsWith('/pve-docs/') || trimmed.startsWith('/docs/') || trimmed.endsWith('.html')
  );
}

function parseBareApiPathTarget(
  trimmed: string,
  defaultProduct: ProxmoxDocProduct
): ParsedApiTarget | null {
  if (!trimmed.startsWith('/') || isHtmlGuidePath(trimmed)) {
    return null;
  }
  return {
    product: trimmed.startsWith('/admin/') ? 'pbs' : defaultProduct,
    apiPath: trimmed,
  };
}

function tryParseApiTopicTarget(
  raw: string,
  defaultProduct: ProxmoxDocProduct
): ParsedApiTarget | null {
  const trimmed = raw.trim();
  return (
    parsePrefixedApiTarget(trimmed) ??
    parseDeepLinkApiTarget(trimmed) ??
    parseBareApiPathTarget(trimmed, defaultProduct)
  );
}

function filterMethodDetails(
  details: Readonly<Record<string, ProxmoxApiMethodDoc>>,
  methodUpper: string | undefined
): Readonly<Record<string, ProxmoxApiMethodDoc>> {
  if (methodUpper === undefined) {
    return details;
  }
  const single = details[methodUpper];
  return single !== undefined ? { [methodUpper]: single } : {};
}

async function resolveApiTopic(
  cache: ProxmoxDocsCache,
  target: ParsedApiTarget,
  params: GetProxmoxDocTopicParams,
  deps: DocsGroundingDeps
): Promise<Record<string, unknown>> {
  const loaded = await loadApiIndexForProduct(
    cache,
    target.product,
    { offline: params.offline === true, ...(params.targetId ? { targetId: params.targetId } : {}) },
    deps
  );
  const matched = loaded.items.find((e) => e.path === target.apiPath);
  if (matched === undefined) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Proxmox ${target.product.toUpperCase()} API endpoint '${target.apiPath}' was not found.`,
      EXIT_CONFIG
    );
  }
  const methodUpper = params.method?.trim().toUpperCase();
  const methodDetails = filterMethodDetails(matched.methodDetails ?? {}, methodUpper);
  return {
    kind: 'api',
    product: matched.product,
    source: loaded.source,
    path: matched.path,
    url: matched.url,
    summary: matched.summary,
    methods: Object.keys(methodDetails),
    method_details: methodDetails,
  };
}

function buildGuideFetchOptions(
  product: ProxmoxDocProduct,
  offline: boolean,
  deps: DocsGroundingDeps
) {
  return {
    timeoutMs: DEFAULT_EXTERNAL_TIMEOUT_MS,
    maxBytes: MAX_DOC_HTML_BYTES,
    offlineMode: offline,
    allowedRedirectValidator: (next: string) => assertAllowedProxmoxDocUrl(next, product),
    maxRedirects: 1,
    ...(deps.fetchFn ? { fetchFn: deps.fetchFn } : {}),
    ...(deps.dnsLookupFn ? { dnsLookupFn: deps.dnsLookupFn } : {}),
  };
}

async function resolveGuideTopic(
  params: GetProxmoxDocTopicParams,
  deps: DocsGroundingDeps
): Promise<Record<string, unknown>> {
  const product: ProxmoxDocProduct = params.product ?? 'pve';
  const url = assertAllowedProxmoxDocUrl(params.docPathOrUrl, product);
  const maxChars = Math.min(Math.max(256, params.maxCharacters ?? 8000), 32_000);
  const res = await safeExternalFetch(
    url,
    buildGuideFetchOptions(product, params.offline === true, deps)
  );
  if (res.status !== 200) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Proxmox documentation returned HTTP ${res.status} for ${url.toString()}.`,
      EXIT_GUARDRAIL
    );
  }
  const readable = extractReadableDocText(res.body);
  const truncated = readable.length > maxChars;
  const content = truncated ? readable.slice(0, maxChars) : readable;
  return {
    kind: 'guide',
    url: url.toString(),
    truncated,
    character_count: content.length,
    content,
  };
}

export async function getProxmoxDocTopic(
  cache: ProxmoxDocsCache,
  params: GetProxmoxDocTopicParams,
  deps: DocsGroundingDeps = {}
): Promise<Record<string, unknown>> {
  const apiTarget = tryParseApiTopicTarget(params.docPathOrUrl, params.product ?? 'pve');
  if (apiTarget !== null) {
    return resolveApiTopic(cache, apiTarget, params, deps);
  }
  return resolveGuideTopic(params, deps);
}
