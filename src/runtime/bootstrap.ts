// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import * as path from 'node:path';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import { loadFleetInventoryFile, type FleetInventory } from '../config/inventory.js';
import { createExportGuestBlueprintHandler } from '../mcp/blueprintHandler.js';
import { createStreamableHttpServer } from '../mcp/httpTransport.js';
import { createLiveMutationHandlers } from '../mcp/liveMutationHandlers.js';
import { createLiveRoHandlers } from '../mcp/liveRoHandlers.js';
import { createProvisionGuestHandler } from '../mcp/provisionHandler.js';
import { createWave3Handlers } from '../mcp/wave3Handlers.js';
import { TargetClientPool } from '../proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../proxmox/liveSafeMode.js';
import type { ProxmoxRestClientOptions } from '../proxmox/restClient.js';
import {
  MIN_PLAN_SIGNING_SECRET_LENGTH,
  type ApprovalMode,
  type SafeModeCallbacks,
} from '../proxmox/safeMode.js';
import {
  DEFAULT_TASK_TIMEOUT_MS,
  resolveTaskTimeoutMs,
  type UpidPollOptions,
} from '../proxmox/upidPoller.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import type { DnsLookupAllFn } from '../security/externalFetch.js';
import { readSecureFileUtf8Sync } from '../security/fileGuard.js';
import {
  parseMcpScopesCsv,
  parseToolsetProfile,
  validateAndCompileHttpAuth,
  type HttpAuthConfig,
  type McpScope,
  type ScopedPrincipal,
  type ToolsetProfileName,
} from '../security/rbac.js';
import { validateCidrEntry } from '../security/ssrfGuard.js';
import { SemaphoreRestClient } from '../semaphore/client.js';
import { DEFAULT_EXPORT_DIR } from '../services/complianceExport.js';
import { createSafeNvdFetchFn, type CveCheckOptions } from '../services/cveMatcher.js';
import { ProxmoxDocsCache } from '../services/docsGrounding.js';
import { createProxmoxMcpServer, type ToolHandlerFn } from '../server.js';
import { createRuntimeSecurityState, type RuntimeSecurityState } from './securityState.js';

export type RuntimeTransportMode = 'stdio' | 'http';
export type EnvMap = Readonly<Record<string, string | undefined>>;

export interface RuntimeConfig {
  readonly inventory: FleetInventory;
  readonly toolsetProfile: ToolsetProfileName;
  readonly allowWrites: boolean;
  readonly approvalMode: ApprovalMode;
  readonly offline: boolean;
  readonly nvdEnabled?: boolean;
  readonly nvdApiKey?: string;
  readonly taskTimeoutMs?: number;
  readonly stdioScopes?: ReadonlySet<McpScope>;
  readonly exportDir?: string;
  readonly manifestDir?: string;
  readonly baselineDir?: string;
  readonly allowedCidrs?: readonly string[];
  readonly planSigningSecret: string;
  readonly semaphoreClient?: SemaphoreRestClient;
  readonly httpAuth?: HttpAuthConfig;
  readonly httpHost: string;
  readonly httpPort: number;
  readonly httpPublicOrigin?: string;
  readonly httpAllowedHosts?: readonly string[];
  readonly httpAllowedClientCidrs?: readonly string[];
  readonly httpTrustedProxies?: readonly string[];
  readonly httpAuditLogFile?: string;
}

export interface FullRuntimeHandlersDeps {
  readonly env?: EnvMap;
  readonly clientOptions?: ProxmoxRestClientOptions;
  readonly pollOptions?: UpidPollOptions;
  readonly safeModeCallbacks?: SafeModeCallbacks;
  readonly securityState?: RuntimeSecurityState;
  readonly docsCache?: ProxmoxDocsCache;
  readonly docsFetchFn?: typeof fetch;
  readonly docsDnsLookupFn?: DnsLookupAllFn;
  readonly nowMs?: () => number;
}

export interface StartRuntimeOptions {
  readonly mode: RuntimeTransportMode;
  readonly config: RuntimeConfig;
  readonly deps?: FullRuntimeHandlersDeps;
  readonly stdioTransport?: Transport;
}

export interface RunningMcpRuntime {
  readonly mode: RuntimeTransportMode;
  readonly port?: number;
  readonly close: () => Promise<void>;
}

function nonEmptyEnv(env: EnvMap, key: string): string | undefined {
  const value = new Map(Object.entries(env)).get(key)?.trim();
  return value !== undefined && value !== '' ? value : undefined;
}

function parseCsvEnv(raw: string | undefined): readonly string[] | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  return items.length > 0 ? items : undefined;
}

function parseStrictBoolean(env: EnvMap, key: string, defaultValue: boolean): boolean {
  const raw = nonEmptyEnv(env, key);
  if (raw === undefined) {
    return defaultValue;
  }
  const lower = raw.toLowerCase();
  if (lower === 'true') {
    return true;
  }
  if (lower === 'false') {
    return false;
  }
  throw new ProxmoxSecurityError(
    'INVALID_CONFIG',
    `Invalid boolean value '${raw}' for ${key}; expected 'true' or 'false'.`,
    EXIT_CONFIG
  );
}

function parseApprovalMode(raw: string | undefined): ApprovalMode {
  if (raw === undefined) {
    return 'code-only';
  }
  if (raw === 'code-only' || raw === 'auto' || raw === 'elicitation-required') {
    return raw;
  }
  throw new ProxmoxSecurityError(
    'INVALID_CONFIG',
    `Invalid PROXMOX_APPROVAL_MODE '${raw}'; expected 'code-only', 'elicitation-required', or 'auto'.`,
    EXIT_CONFIG
  );
}

function parsePositiveInt(raw: string | undefined, fallback: number, key: string): number {
  if (raw === undefined) {
    return fallback;
  }
  if (!/^\d+$/.test(raw)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Invalid positive integer '${raw}' for ${key}.`,
      EXIT_CONFIG
    );
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n <= 0) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Invalid positive integer '${raw}' for ${key}.`,
      EXIT_CONFIG
    );
  }
  return n;
}

function isValidPortNumber(n: number): boolean {
  return Number.isInteger(n) && n >= 0 && n <= 65_535;
}

function parseHttpPort(raw: string | undefined): number {
  if (raw === undefined) {
    return 8787;
  }
  const n = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (!isValidPortNumber(n)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Invalid PROXMOX_HTTP_PORT '${raw}'; expected integer 0..65535.`,
      EXIT_CONFIG
    );
  }
  return n;
}

function loadOptionalInventory(env: EnvMap): FleetInventory {
  const filePath = nonEmptyEnv(env, 'PROXMOX_INVENTORY_FILE');
  return filePath !== undefined ? loadFleetInventoryFile(filePath) : { targets: Object.freeze([]) };
}

function parsePositiveIntCsv(raw: string | undefined, key: string): readonly number[] {
  const items = parseCsvEnv(raw) ?? [];
  return items.map((item) => parsePositiveInt(item, 1, key));
}

function loadOptionalSemaphore(
  env: EnvMap,
  offline: boolean,
  allowedCidrs?: readonly string[]
): SemaphoreRestClient | undefined {
  const baseUrl = nonEmptyEnv(env, 'SEMAPHORE_URL');
  const apiToken = nonEmptyEnv(env, 'SEMAPHORE_API_TOKEN');
  if (baseUrl === undefined || apiToken === undefined) {
    return undefined;
  }
  const allowedIds = parsePositiveIntCsv(
    nonEmptyEnv(env, 'SEMAPHORE_ALLOWED_TEMPLATE_IDS'),
    'SEMAPHORE_ALLOWED_TEMPLATE_IDS'
  );
  const tlsCaFile = nonEmptyEnv(env, 'SEMAPHORE_TLS_CA_FILE');
  const urlPolicy = {
    offlineMode: offline,
    ...(allowedCidrs !== undefined ? { allowedCidrs } : {}),
  };
  return new SemaphoreRestClient({
    baseUrl,
    apiToken,
    projectId: parsePositiveInt(
      nonEmptyEnv(env, 'SEMAPHORE_PROJECT_ID'),
      1,
      'SEMAPHORE_PROJECT_ID'
    ),
    allowedTemplateIds: allowedIds,
    urlPolicy,
    ...(tlsCaFile !== undefined ? { tlsCaFile } : {}),
  });
}

function parseJwtAlg(raw: string | undefined): 'ES256' | 'RS256' | undefined {
  if (raw === undefined) {
    return undefined;
  }
  if (raw === 'ES256' || raw === 'RS256') {
    return raw;
  }
  throw new ProxmoxSecurityError(
    'INVALID_CONFIG',
    `Unsupported PROXMOX_JWT_ALG '${raw}'; expected ES256 or RS256.`,
    EXIT_CONFIG
  );
}

function loadJwtIdentityFields(env: EnvMap): Partial<HttpAuthConfig> {
  const jwtIssuer = nonEmptyEnv(env, 'PROXMOX_JWT_ISSUER');
  const jwtAudience = nonEmptyEnv(env, 'PROXMOX_JWT_AUDIENCE');
  const jwtAlg = parseJwtAlg(nonEmptyEnv(env, 'PROXMOX_JWT_ALG'));
  return {
    ...(jwtIssuer !== undefined ? { jwtIssuer } : {}),
    ...(jwtAudience !== undefined ? { jwtAudience } : {}),
    ...(jwtAlg !== undefined ? { jwtAlg } : {}),
  };
}

function loadJwtAndOidcFields(
  env: EnvMap,
  offline: boolean,
  allowedCidrs?: readonly string[]
): Partial<HttpAuthConfig> {
  const jwtPubkeyFile = nonEmptyEnv(env, 'PROXMOX_JWT_PUBLIC_KEY_FILE');
  const oidcJwksUrl = nonEmptyEnv(env, 'PROXMOX_OIDC_JWKS_URL');
  const oidcPolicy = allowedCidrs !== undefined ? { oidcUrlPolicy: { allowedCidrs } } : {};
  return {
    ...(jwtPubkeyFile !== undefined ? { jwtPubkeyFile } : {}),
    ...(oidcJwksUrl !== undefined ? { oidcJwksUrl, oidcOfflineMode: offline, ...oidcPolicy } : {}),
    ...loadJwtIdentityFields(env),
  };
}

function loadOptionalHttpAuth(
  env: EnvMap,
  offline: boolean,
  allowedCidrs?: readonly string[]
): HttpAuthConfig | undefined {
  const bearerToken = nonEmptyEnv(env, 'PROXMOX_HTTP_TOKEN');
  const scopedTokensFile = nonEmptyEnv(env, 'PROXMOX_RBAC_TOKENS_FILE');
  const auth: HttpAuthConfig = {
    ...(bearerToken !== undefined ? { bearerToken } : {}),
    ...(scopedTokensFile !== undefined ? { scopedTokensFile } : {}),
    ...loadJwtAndOidcFields(env, offline, allowedCidrs),
  };
  return Object.keys(auth).length > 0 ? auth : undefined;
}

function pickOptionalEnvStrings(
  env: EnvMap
): Pick<RuntimeConfig, 'baselineDir' | 'manifestDir' | 'nvdApiKey'> {
  const baselineDir = nonEmptyEnv(env, 'PROXMOX_BASELINE_DIR');
  const manifestDir = nonEmptyEnv(env, 'PROXMOX_MANIFEST_DIR');
  const nvdApiKey = nonEmptyEnv(env, 'PROXMOX_NVD_API_KEY');
  return {
    ...(baselineDir !== undefined ? { baselineDir } : {}),
    ...(manifestDir !== undefined ? { manifestDir } : {}),
    ...(nvdApiKey !== undefined ? { nvdApiKey } : {}),
  };
}

function pickOptionalRuntimeExtras(
  env: EnvMap,
  offline: boolean
): Pick<
  RuntimeConfig,
  | 'allowedCidrs'
  | 'baselineDir'
  | 'manifestDir'
  | 'nvdApiKey'
  | 'semaphoreClient'
  | 'httpAuth'
  | 'httpAllowedHosts'
  | 'httpAllowedClientCidrs'
  | 'httpTrustedProxies'
  | 'httpPublicOrigin'
> {
  const allowedCidrs = parseCsvEnv(nonEmptyEnv(env, 'PROXMOX_ALLOWED_CIDRS'));
  validateOptionalCidrs(allowedCidrs);
  const semaphoreClient = loadOptionalSemaphore(env, offline, allowedCidrs);
  const httpAuth = loadOptionalHttpAuth(env, offline, allowedCidrs);
  return {
    ...(allowedCidrs !== undefined ? { allowedCidrs } : {}),
    ...pickOptionalEnvStrings(env),
    ...(semaphoreClient !== undefined ? { semaphoreClient } : {}),
    ...(httpAuth !== undefined ? { httpAuth } : {}),
    ...pickOptionalHttpAllowlists(env),
  };
}

function pickOptionalHttpAllowlists(
  env: EnvMap
): Pick<
  RuntimeConfig,
  'httpAllowedHosts' | 'httpAllowedClientCidrs' | 'httpTrustedProxies' | 'httpPublicOrigin'
> {
  const hosts = parseCsvEnv(nonEmptyEnv(env, 'PROXMOX_HTTP_ALLOWED_HOSTS'));
  const cidrs = parseCsvEnv(nonEmptyEnv(env, 'PROXMOX_HTTP_ALLOWED_CIDRS'));
  const proxies = parseCsvEnv(nonEmptyEnv(env, 'PROXMOX_HTTP_TRUSTED_PROXIES'));
  const publicOrigin = nonEmptyEnv(env, 'PROXMOX_HTTP_PUBLIC_ORIGIN');
  return {
    ...(hosts !== undefined ? { httpAllowedHosts: hosts } : {}),
    ...(cidrs !== undefined ? { httpAllowedClientCidrs: cidrs } : {}),
    ...(proxies !== undefined ? { httpTrustedProxies: proxies } : {}),
    ...(publicOrigin !== undefined ? { httpPublicOrigin: publicOrigin } : {}),
  };
}

function assertSigningSecretLength(rawSecret: string): void {
  if (rawSecret.length < MIN_PLAN_SIGNING_SECRET_LENGTH) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `PROXMOX_PLAN_SIGNING_SECRET must be at least ${MIN_PLAN_SIGNING_SECRET_LENGTH} characters.`,
      EXIT_GUARDRAIL
    );
  }
}

function resolvePlanSigningSecret(env: EnvMap, allowWrites: boolean): string {
  const rawSecret = nonEmptyEnv(env, 'PROXMOX_PLAN_SIGNING_SECRET');
  if (rawSecret !== undefined) {
    assertSigningSecretLength(rawSecret);
    return rawSecret;
  }
  if (allowWrites) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      'PROXMOX_PLAN_SIGNING_SECRET (>= 32 chars) is required when PROXMOX_ALLOW_WRITES=true.',
      EXIT_CONFIG
    );
  }
  return crypto.randomBytes(32).toString('hex');
}

function validateOptionalCidrs(cidrs?: readonly string[]): void {
  for (const cidr of cidrs ?? []) {
    validateCidrEntry(cidr);
  }
}

function validateRuntimeCidrExtras(
  extras: Pick<RuntimeConfig, 'allowedCidrs' | 'httpAllowedClientCidrs' | 'httpTrustedProxies'>
): void {
  validateOptionalCidrs(extras.allowedCidrs);
  validateOptionalCidrs(extras.httpAllowedClientCidrs);
  validateOptionalCidrs(extras.httpTrustedProxies);
}

function resolveEnvString(env: EnvMap, key: string, fallback: string): string {
  return nonEmptyEnv(env, key) ?? fallback;
}

export function loadRuntimeConfigFromEnv(env: EnvMap = process.env): RuntimeConfig {
  const offline = parseStrictBoolean(env, 'PROXMOX_OFFLINE', false);
  const allowWrites = parseStrictBoolean(env, 'PROXMOX_ALLOW_WRITES', false);
  const nvdEnabled = parseStrictBoolean(env, 'PROXMOX_NVD_ENABLED', false);
  const httpAuditLogFile = nonEmptyEnv(env, 'PROXMOX_HTTP_AUDIT_LOG_FILE');
  const extras = pickOptionalRuntimeExtras(env, offline);
  validateRuntimeCidrExtras(extras);
  return {
    inventory: loadOptionalInventory(env),
    toolsetProfile: parseToolsetProfile(resolveEnvString(env, 'PROXMOX_TOOLSET_PROFILE', 'sre-ro')),
    allowWrites,
    approvalMode: parseApprovalMode(nonEmptyEnv(env, 'PROXMOX_APPROVAL_MODE')),
    offline,
    nvdEnabled,
    taskTimeoutMs: resolveTaskTimeoutMs(nonEmptyEnv(env, 'PROXMOX_TASK_TIMEOUT_MS')),
    stdioScopes: parseMcpScopesCsv(nonEmptyEnv(env, 'PROXMOX_STDIO_SCOPES')),
    exportDir: resolveEnvString(env, 'PROXMOX_EXPORT_DIR', DEFAULT_EXPORT_DIR),
    planSigningSecret: resolvePlanSigningSecret(env, allowWrites),
    httpHost: resolveEnvString(env, 'PROXMOX_HTTP_HOST', '127.0.0.1'),
    httpPort: parseHttpPort(nonEmptyEnv(env, 'PROXMOX_HTTP_PORT')),
    ...(httpAuditLogFile ? { httpAuditLogFile } : {}),
    ...extras,
  };
}

function buildClientPool(config: RuntimeConfig, deps: FullRuntimeHandlersDeps): TargetClientPool {
  const urlPolicy = {
    offlineMode: config.offline,
    ...(config.allowedCidrs ? { allowedCidrs: config.allowedCidrs } : {}),
  };
  return new TargetClientPool({
    ...(deps.env ? { env: deps.env } : {}),
    clientOptions: { urlPolicy, ...(deps.clientOptions ?? {}) },
  });
}

function buildListTargetsHandler(clientPool: TargetClientPool): ToolHandlerFn {
  return (_args, ctx) => {
    const targets = ctx.inventory.targets.map((t) => ({
      id: t.id,
      name: t.name,
      kind: t.kind,
      host: t.host,
      port: t.port,
      token_id: t.tokenId,
      token_secret_env: t.tokenSecretEnv,
      allow_writes: t.allowWrites,
      tags: [...t.tags],
      tls_pinned: t.tlsFingerprintSha256 !== undefined,
      circuit_state: clientPool.getCircuitState(t.id),
    }));
    return {
      ok: true,
      tool: 'proxmox_list_targets',
      status: 'OK',
      summary: `Listed ${targets.length} configured Proxmox target(s).`,
      data: { count: targets.length, targets },
      warnings: [],
    };
  };
}

function resolveDefaultPollOptions(
  config: RuntimeConfig,
  override?: UpidPollOptions
): UpidPollOptions {
  return {
    timeoutMs: config.taskTimeoutMs ?? DEFAULT_TASK_TIMEOUT_MS,
    ...override,
  };
}

function buildWave3RuntimeHandlers(
  config: RuntimeConfig,
  clientPool: TargetClientPool,
  deps: FullRuntimeHandlersDeps,
  securityState: RuntimeSecurityState
): Record<string, ToolHandlerFn> {
  const pollOptions = resolveDefaultPollOptions(config, deps.pollOptions);
  return createWave3Handlers({
    planSigningSecret: config.planSigningSecret,
    approvalMode: config.approvalMode,
    planStore: securityState.planStore,
    nonceStore: securityState.nonceStore,
    clientPool,
    exportDir: config.exportDir ?? DEFAULT_EXPORT_DIR,
    safeModeCallbacksFactory: (target, plan, params, plannedBody) =>
      createLiveSafeModeCallbacks({
        target,
        clientPool,
        plan,
        params,
        ...(plannedBody !== undefined ? { plannedBody } : {}),
        pollOptions,
      }),
    ...(config.semaphoreClient ? { semaphoreClient: config.semaphoreClient } : {}),
    ...(deps.safeModeCallbacks ? { safeModeCallbacks: deps.safeModeCallbacks } : {}),
    ...(deps.nowMs ? { nowMs: deps.nowMs } : {}),
  });
}

function buildCveOptions(config: RuntimeConfig): CveCheckOptions {
  if (config.nvdEnabled !== true || config.offline) {
    return { offlineMode: config.offline };
  }
  return {
    offlineMode: false,
    ...(config.nvdApiKey ? { nvdApiKey: config.nvdApiKey } : {}),
    fetchNvdFn: createSafeNvdFetchFn({
      offlineMode: false,
      ...(config.nvdApiKey ? { nvdApiKey: config.nvdApiKey } : {}),
    }),
  };
}

function pickOptionalDocsDeps(deps: FullRuntimeHandlersDeps) {
  return {
    ...(deps.docsFetchFn ? { docsFetchFn: deps.docsFetchFn } : {}),
    ...(deps.docsDnsLookupFn ? { docsDnsLookupFn: deps.docsDnsLookupFn } : {}),
    ...(deps.nowMs ? { nowMs: deps.nowMs } : {}),
  };
}

function buildDiffOptions(config: RuntimeConfig) {
  if (config.baselineDir === undefined && config.manifestDir === undefined) {
    return undefined;
  }
  return {
    ...(config.baselineDir ? { fileOptions: { allowedBaseDir: config.baselineDir } } : {}),
    ...(config.manifestDir ? { allowedManifestDir: config.manifestDir } : {}),
  };
}

function buildLiveRoDeps(
  config: RuntimeConfig,
  clientPool: TargetClientPool,
  deps: FullRuntimeHandlersDeps
) {
  const diffOptions = buildDiffOptions(config);
  return {
    clientPool,
    cveOptions: buildCveOptions(config),
    ...(diffOptions ? { diffOptions } : {}),
    docsCache: deps.docsCache ?? new ProxmoxDocsCache(),
    docsOffline: config.offline,
    ...pickOptionalDocsDeps(deps),
  };
}

function resolveOrCreateSecurityState(
  config: RuntimeConfig,
  existing?: RuntimeSecurityState
): RuntimeSecurityState {
  if (existing !== undefined) {
    return existing;
  }
  return createRuntimeSecurityState({
    ...(config.httpAuth ? { httpAuth: config.httpAuth } : {}),
    ...(config.httpAuditLogFile ? { auditLogFile: config.httpAuditLogFile } : {}),
  });
}

function createHandlersWithPool(
  config: RuntimeConfig,
  deps: FullRuntimeHandlersDeps,
  securityState: RuntimeSecurityState
): { readonly handlers: Record<string, ToolHandlerFn>; readonly clientPool: TargetClientPool } {
  const clientPool = buildClientPool(config, deps);
  const liveRo = createLiveRoHandlers(buildLiveRoDeps(config, clientPool, deps));
  const pollOptions = resolveDefaultPollOptions(config, deps.pollOptions);
  const liveMutations = createLiveMutationHandlers({
    clientPool,
    pollOptions,
  });
  const resolvedManifestDir =
    config.manifestDir ?? path.join(config.exportDir ?? DEFAULT_EXPORT_DIR, 'manifests');
  const provisionGuest = createProvisionGuestHandler({
    clientPool,
    planSigningSecret: config.planSigningSecret,
    approvalMode: config.approvalMode,
    planStore: securityState.planStore,
    nonceStore: securityState.nonceStore,
    pollOptions,
    manifestDir: resolvedManifestDir,
    ...(deps.nowMs ? { nowMs: deps.nowMs } : {}),
  });
  const exportBlueprint = createExportGuestBlueprintHandler({
    clientPool,
    manifestDir: resolvedManifestDir,
    ...(deps.nowMs ? { nowMs: deps.nowMs } : {}),
  });
  return {
    clientPool,
    handlers: {
      proxmox_list_targets: buildListTargetsHandler(clientPool),
      ...liveRo,
      proxmox_export_guest_blueprint: exportBlueprint,
      ...buildWave3RuntimeHandlers(config, clientPool, deps, securityState),
      ...liveMutations,
      proxmox_provision_guest: provisionGuest,
    },
  };
}

export function createFullRuntimeHandlers(
  config: RuntimeConfig,
  deps: FullRuntimeHandlersDeps = {}
): Record<string, ToolHandlerFn> {
  const securityState = resolveOrCreateSecurityState(config, deps.securityState);
  return createHandlersWithPool(config, deps, securityState).handlers;
}

function buildStdioPrincipal(config: RuntimeConfig): ScopedPrincipal {
  const scopes = config.stdioScopes ?? new Set<McpScope>(['proxmox:read', 'proxmox:audit']);
  return {
    principalId: 'stdio-local',
    authMethod: 'stdio_local',
    role: 'admin',
    scopes,
    toolsetProfile: config.toolsetProfile,
  };
}

async function closeSharedPools(
  clientPool: TargetClientPool,
  semaphoreClient?: SemaphoreRestClient
): Promise<void> {
  await Promise.allSettled([
    clientPool.close(),
    semaphoreClient !== undefined ? semaphoreClient.close() : Promise.resolve(),
  ]);
}

async function startStdioRuntime(
  config: RuntimeConfig,
  handlers: Record<string, ToolHandlerFn>,
  clientPool: TargetClientPool,
  transportOverride?: Transport
): Promise<RunningMcpRuntime> {
  const server = createProxmoxMcpServer({
    inventory: config.inventory,
    toolsetProfile: config.toolsetProfile,
    allowWrites: config.allowWrites,
    principal: buildStdioPrincipal(config),
    handlers,
  });
  const transport = transportOverride ?? new StdioServerTransport();
  await server.connect(transport);
  return {
    mode: 'stdio',
    close: async () => {
      await server.close();
      await closeSharedPools(clientPool, config.semaphoreClient);
    },
  };
}

function preloadOptionalFile(
  preloaded: string | undefined,
  filePath: string | undefined,
  fileOptions?: HttpAuthConfig['fileOptions']
): string | undefined {
  if (preloaded !== undefined) {
    return preloaded;
  }
  return filePath ? readSecureFileUtf8Sync(filePath, fileOptions) : undefined;
}

function hydrateCachedHttpAuth(
  auth: HttpAuthConfig,
  securityState: RuntimeSecurityState
): HttpAuthConfig {
  const preloadedJwtPublicKeyPem = preloadOptionalFile(
    auth.preloadedJwtPublicKeyPem,
    auth.jwtPubkeyFile,
    auth.fileOptions
  );
  const preloadedScopedTokensRaw = preloadOptionalFile(
    auth.preloadedScopedTokensRaw,
    auth.scopedTokensFile,
    auth.fileOptions
  );
  return {
    ...auth,
    ...(preloadedJwtPublicKeyPem ? { preloadedJwtPublicKeyPem } : {}),
    ...(preloadedScopedTokensRaw ? { preloadedScopedTokensRaw } : {}),
    ...(securityState.oidcJwksVerifier ? { oidcJwksVerifier: securityState.oidcJwksVerifier } : {}),
  };
}

function pickOptionalStreamableNetworkExtras(config: RuntimeConfig) {
  return {
    ...(config.httpAllowedHosts ? { allowedHosts: config.httpAllowedHosts } : {}),
    ...(config.httpAllowedClientCidrs ? { allowedClientCidrs: config.httpAllowedClientCidrs } : {}),
    ...(config.httpTrustedProxies ? { trustedProxies: config.httpTrustedProxies } : {}),
  };
}

function pickOptionalStreamableExtras(config: RuntimeConfig, hydratedAuth: HttpAuthConfig) {
  return {
    ...(hydratedAuth.jwtIssuer ? { authorizationServers: [hydratedAuth.jwtIssuer] } : {}),
    ...(config.httpPublicOrigin ? { publicOrigin: config.httpPublicOrigin } : {}),
    ...pickOptionalStreamableNetworkExtras(config),
  };
}

function buildStreamableHttpOptions(
  config: RuntimeConfig,
  auth: HttpAuthConfig,
  handlers: Record<string, ToolHandlerFn>,
  securityState: RuntimeSecurityState
) {
  const hydratedAuth = hydrateCachedHttpAuth(auth, securityState);
  return {
    auth: hydratedAuth,
    rateLimiter: securityState.rateLimiter,
    ...(securityState.auditSink ? { auditSink: securityState.auditSink } : {}),
    serverOptions: {
      inventory: config.inventory,
      toolsetProfile: config.toolsetProfile,
      allowWrites: config.allowWrites,
      handlers,
    },
    ...pickOptionalStreamableExtras(config, hydratedAuth),
  };
}

export function assertHttpRuntimeReady(config: RuntimeConfig): HttpAuthConfig {
  if (config.approvalMode !== 'code-only') {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `PROXMOX_APPROVAL_MODE='${config.approvalMode}' is forbidden on stateless Streamable HTTP; only 'code-only' is permitted on HTTP ('elicitation-required' is stdio-only).`,
      EXIT_CONFIG
    );
  }
  if (config.httpAuth === undefined) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'HTTP transport requires PROXMOX_HTTP_TOKEN, PROXMOX_RBAC_TOKENS_FILE, PROXMOX_JWT_PUBLIC_KEY_FILE, or PROXMOX_OIDC_JWKS_URL.',
      EXIT_GUARDRAIL
    );
  }
  validateAndCompileHttpAuth(config.httpAuth);
  return config.httpAuth;
}

async function startHttpRuntime(
  config: RuntimeConfig,
  handlers: Record<string, ToolHandlerFn>,
  securityState: RuntimeSecurityState,
  clientPool: TargetClientPool
): Promise<RunningMcpRuntime> {
  const validatedAuth = assertHttpRuntimeReady(config);
  const httpOptions = buildStreamableHttpOptions(config, validatedAuth, handlers, securityState);
  const httpServer = createStreamableHttpServer(httpOptions);
  await new Promise<void>((resolve, reject) => {
    httpServer.once('error', reject);
    httpServer.listen(config.httpPort, config.httpHost, () => {
      httpServer.removeListener('error', reject);
      resolve();
    });
  });
  const addr = httpServer.address() as AddressInfo;
  return {
    mode: 'http',
    port: addr.port,
    close: async () => {
      await new Promise<void>((resolve, reject) => {
        httpServer.closeAllConnections();
        httpServer.close((err) => (err ? reject(err) : resolve()));
      });
      await closeSharedPools(clientPool, config.semaphoreClient);
      await securityState.auditSink?.close?.();
    },
  };
}

export async function startMcpRuntime(options: StartRuntimeOptions): Promise<RunningMcpRuntime> {
  const securityState = resolveOrCreateSecurityState(options.config, options.deps?.securityState);
  const { handlers, clientPool } = createHandlersWithPool(
    options.config,
    { ...options.deps, securityState },
    securityState
  );
  if (options.mode === 'http') {
    return startHttpRuntime(options.config, handlers, securityState, clientPool);
  }
  return startStdioRuntime(options.config, handlers, clientPool, options.stdioTransport);
}
