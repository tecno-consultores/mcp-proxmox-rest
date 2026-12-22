// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import {
  DEFAULT_EXTERNAL_TIMEOUT_MS,
  MAX_APIDOC_BYTES,
  MAX_DOC_HTML_BYTES,
  assertAllowedApiDocUrl,
  assertAllowedProxmoxDocUrl,
  safeExternalFetch,
} from '../security/externalFetch.js';
import {
  DOCS_INDEX_TTL_MS,
  DOCS_NEGATIVE_TTL_MS,
  OFFICIAL_GUIDE_CATALOG,
  OFFLINE_PROXMOX_API_INDEX,
  ProxmoxDocsCache,
  offlineApiForProduct,
  type DocsGroundingDeps,
  type GetProxmoxDocTopicParams,
  type LoadedApiIndex,
  type ProxmoxApiMethodDoc,
  type ProxmoxDocEntry,
  type ProxmoxDocKind,
  type ProxmoxDocKindFilter,
  type ProxmoxDocProduct,
  type ProxmoxDocProductFilter,
  type ProxmoxDocSource,
  type SearchProxmoxDocsParams,
} from './docsCatalog.js';
import {
  extractApiSchemaJson,
  extractReadableDocText,
  parseProxmoxApiDocJs,
} from './docsSchemaParser.js';

export {
  DOCS_INDEX_TTL_MS,
  DOCS_NEGATIVE_TTL_MS,
  OFFICIAL_GUIDE_CATALOG,
  OFFLINE_PROXMOX_API_INDEX,
  ProxmoxDocsCache,
  extractApiSchemaJson,
  extractReadableDocText,
  parseProxmoxApiDocJs,
  type DocsGroundingDeps,
  type GetProxmoxDocTopicParams,
  type LoadedApiIndex,
  type ProxmoxApiMethodDoc,
  type ProxmoxDocEntry,
  type ProxmoxDocKind,
  type ProxmoxDocKindFilter,
  type ProxmoxDocProduct,
  type ProxmoxDocProductFilter,
  type ProxmoxDocSource,
  type SearchProxmoxDocsParams,
};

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
