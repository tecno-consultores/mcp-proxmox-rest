// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import * as crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import type { Transport } from '@modelcontextprotocol/sdk/shared/transport.js';
import { loadFleetInventoryFile, type FleetInventory } from '../config/inventory.js';
import { createStreamableHttpServer } from '../mcp/httpTransport.js';
import { createLiveMutationHandlers } from '../mcp/liveMutationHandlers.js';
import { createLiveRoHandlers } from '../mcp/liveRoHandlers.js';
import { createWave3Handlers } from '../mcp/wave3Handlers.js';
import { TargetClientPool } from '../proxmox/liveCollector.js';
import { createLiveSafeModeCallbacks } from '../proxmox/liveSafeMode.js';
import type { ProxmoxRestClientOptions } from '../proxmox/restClient.js';
import type { ApprovalMode, SafeModeCallbacks } from '../proxmox/safeMode.js';
import type { UpidPollOptions } from '../proxmox/upidPoller.js';
import { EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import {
  parseToolsetProfile,
  type HttpAuthConfig,
  type ToolsetProfileName,
} from '../security/rbac.js';
import { SemaphoreRestClient, type SemaphoreFetchFn } from '../semaphore/client.js';
import { ProxmoxDocsCache } from '../services/docsGrounding.js';
import { createProxmoxMcpServer, type ToolHandlerFn } from '../server.js';

export type RuntimeTransportMode = 'stdio' | 'http';
export type EnvMap = Readonly<Record<string, string | undefined>>;

export interface RuntimeConfig {
  readonly inventory: FleetInventory;
  readonly toolsetProfile: ToolsetProfileName;
  readonly allowWrites: boolean;
  readonly approvalMode: ApprovalMode;
  readonly offline: boolean;
  readonly allowedCidrs?: readonly string[];
  readonly planSigningSecret: string;
  readonly semaphoreClient?: SemaphoreRestClient;
  readonly httpAuth?: HttpAuthConfig;
  readonly httpHost: string;
  readonly httpPort: number;
  readonly httpAllowedHosts?: readonly string[];
  readonly httpAllowedClientCidrs?: readonly string[];
}

export interface FullRuntimeHandlersDeps {
  readonly env?: EnvMap;
  readonly clientOptions?: ProxmoxRestClientOptions;
  readonly pollOptions?: UpidPollOptions;
  readonly safeModeCallbacks?: SafeModeCallbacks;
  readonly docsCache?: ProxmoxDocsCache;
  readonly docsFetchFn?: typeof fetch;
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

function parseApprovalMode(raw: string | undefined): ApprovalMode {
  return raw === 'auto' || raw === 'elicitation-required' ? raw : 'code-only';
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  const n = Number(raw ?? String(fallback));
  return Number.isInteger(n) && n > 0 ? n : fallback;
}

function parseHttpPort(raw: string | undefined): number {
  const n = Number(raw ?? '8787');
  return Number.isInteger(n) && n >= 0 && n <= 65_535 ? n : 8787;
}

function loadOptionalInventory(env: EnvMap): FleetInventory {
  const filePath = nonEmptyEnv(env, 'PROXMOX_INVENTORY_FILE');
  return filePath !== undefined ? loadFleetInventoryFile(filePath) : { targets: Object.freeze([]) };
}

function loadOptionalSemaphore(
  env: EnvMap,
  fetchFn?: SemaphoreFetchFn
): SemaphoreRestClient | undefined {
  const baseUrl = nonEmptyEnv(env, 'SEMAPHORE_URL');
  const apiToken = nonEmptyEnv(env, 'SEMAPHORE_API_TOKEN');
  if (baseUrl === undefined || apiToken === undefined) {
    return undefined;
  }
  const allowedIds = (parseCsvEnv(nonEmptyEnv(env, 'SEMAPHORE_ALLOWED_TEMPLATE_IDS')) ?? [])
    .map((v) => Number(v))
    .filter((n) => Number.isInteger(n) && n > 0);
  return new SemaphoreRestClient({
    baseUrl,
    apiToken,
    projectId: parsePositiveInt(nonEmptyEnv(env, 'SEMAPHORE_PROJECT_ID'), 1),
    allowedTemplateIds: allowedIds,
    ...(fetchFn ? { fetchFn } : {}),
  });
}

function parseJwtAlg(raw: string | undefined): 'ES256' | 'RS256' | undefined {
  return raw === 'ES256' || raw === 'RS256' ? raw : undefined;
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

function loadJwtAndOidcFields(env: EnvMap, offline: boolean): Partial<HttpAuthConfig> {
  const jwtPubkeyFile = nonEmptyEnv(env, 'PROXMOX_JWT_PUBLIC_KEY_FILE');
  const oidcJwksUrl = nonEmptyEnv(env, 'PROXMOX_OIDC_JWKS_URL');
  return {
    ...(jwtPubkeyFile !== undefined ? { jwtPubkeyFile } : {}),
    ...(oidcJwksUrl !== undefined ? { oidcJwksUrl, oidcOfflineMode: offline } : {}),
    ...loadJwtIdentityFields(env),
  };
}

function loadOptionalHttpAuth(env: EnvMap, offline: boolean): HttpAuthConfig | undefined {
  const bearerToken = nonEmptyEnv(env, 'PROXMOX_HTTP_TOKEN');
  const scopedTokensFile = nonEmptyEnv(env, 'PROXMOX_RBAC_TOKENS_FILE');
  const auth: HttpAuthConfig = {
    ...(bearerToken !== undefined ? { bearerToken } : {}),
    ...(scopedTokensFile !== undefined ? { scopedTokensFile } : {}),
    ...loadJwtAndOidcFields(env, offline),
  };
  return Object.keys(auth).length > 0 ? auth : undefined;
}

function pickOptionalRuntimeExtras(
  env: EnvMap,
  offline: boolean
): Pick<
  RuntimeConfig,
  'allowedCidrs' | 'semaphoreClient' | 'httpAuth' | 'httpAllowedHosts' | 'httpAllowedClientCidrs'
> {
  const extras: {
    allowedCidrs?: readonly string[];
    semaphoreClient?: SemaphoreRestClient;
    httpAuth?: HttpAuthConfig;
    httpAllowedHosts?: readonly string[];
    httpAllowedClientCidrs?: readonly string[];
  } = {};
  const allowedCidrs = parseCsvEnv(nonEmptyEnv(env, 'PROXMOX_ALLOWED_CIDRS'));
  if (allowedCidrs !== undefined) {
    extras.allowedCidrs = allowedCidrs;
  }
  const semaphoreClient = loadOptionalSemaphore(env);
  if (semaphoreClient !== undefined) {
    extras.semaphoreClient = semaphoreClient;
  }
  const httpAuth = loadOptionalHttpAuth(env, offline);
  if (httpAuth !== undefined) {
    extras.httpAuth = httpAuth;
  }
  return { ...extras, ...pickOptionalHttpAllowlists(env) };
}

function pickOptionalHttpAllowlists(
  env: EnvMap
): Pick<RuntimeConfig, 'httpAllowedHosts' | 'httpAllowedClientCidrs'> {
  const hosts = parseCsvEnv(nonEmptyEnv(env, 'PROXMOX_HTTP_ALLOWED_HOSTS'));
  const cidrs = parseCsvEnv(nonEmptyEnv(env, 'PROXMOX_HTTP_ALLOWED_CIDRS'));
  return {
    ...(hosts !== undefined ? { httpAllowedHosts: hosts } : {}),
    ...(cidrs !== undefined ? { httpAllowedClientCidrs: cidrs } : {}),
  };
}

export function loadRuntimeConfigFromEnv(env: EnvMap = process.env): RuntimeConfig {
  const secret =
    nonEmptyEnv(env, 'PROXMOX_PLAN_SIGNING_SECRET') ?? crypto.randomBytes(32).toString('hex');
  const offline = nonEmptyEnv(env, 'PROXMOX_OFFLINE') === 'true';
  return {
    inventory: loadOptionalInventory(env),
    toolsetProfile: parseToolsetProfile(nonEmptyEnv(env, 'PROXMOX_TOOLSET_PROFILE') ?? 'sre-ro'),
    allowWrites: nonEmptyEnv(env, 'PROXMOX_ALLOW_WRITES') === 'true',
    approvalMode: parseApprovalMode(nonEmptyEnv(env, 'PROXMOX_APPROVAL_MODE')),
    offline,
    planSigningSecret: secret,
    httpHost: nonEmptyEnv(env, 'PROXMOX_HTTP_HOST') ?? '127.0.0.1',
    httpPort: parseHttpPort(nonEmptyEnv(env, 'PROXMOX_HTTP_PORT')),
    ...pickOptionalRuntimeExtras(env, offline),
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

function buildWave3RuntimeHandlers(
  config: RuntimeConfig,
  clientPool: TargetClientPool,
  deps: FullRuntimeHandlersDeps
): Record<string, ToolHandlerFn> {
  return createWave3Handlers({
    planSigningSecret: config.planSigningSecret,
    approvalMode: config.approvalMode,
    safeModeCallbacksFactory: (target, plan, params) =>
      createLiveSafeModeCallbacks({
        target,
        clientPool,
        plan,
        params,
        ...(deps.pollOptions ? { pollOptions: deps.pollOptions } : {}),
      }),
    ...(config.semaphoreClient ? { semaphoreClient: config.semaphoreClient } : {}),
    ...(deps.safeModeCallbacks ? { safeModeCallbacks: deps.safeModeCallbacks } : {}),
    ...(deps.nowMs ? { nowMs: deps.nowMs } : {}),
  });
}

function buildLiveRoDeps(
  config: RuntimeConfig,
  clientPool: TargetClientPool,
  deps: FullRuntimeHandlersDeps
) {
  return {
    clientPool,
    cveOptions: { offlineMode: config.offline },
    docsCache: deps.docsCache ?? new ProxmoxDocsCache(),
    docsOffline: config.offline,
    ...(deps.docsFetchFn ? { docsFetchFn: deps.docsFetchFn } : {}),
    ...(deps.nowMs ? { nowMs: deps.nowMs } : {}),
  };
}

export function createFullRuntimeHandlers(
  config: RuntimeConfig,
  deps: FullRuntimeHandlersDeps = {}
): Record<string, ToolHandlerFn> {
  const clientPool = buildClientPool(config, deps);
  const liveRo = createLiveRoHandlers(buildLiveRoDeps(config, clientPool, deps));
  const liveMutations = createLiveMutationHandlers({
    clientPool,
    ...(deps.pollOptions ? { pollOptions: deps.pollOptions } : {}),
  });
  return {
    proxmox_list_targets: buildListTargetsHandler(clientPool),
    ...liveRo,
    ...buildWave3RuntimeHandlers(config, clientPool, deps),
    ...liveMutations,
  };
}

async function startStdioRuntime(
  config: RuntimeConfig,
  handlers: Record<string, ToolHandlerFn>,
  transportOverride?: Transport
): Promise<RunningMcpRuntime> {
  const server = createProxmoxMcpServer({
    inventory: config.inventory,
    toolsetProfile: config.toolsetProfile,
    allowWrites: config.allowWrites,
    handlers,
  });
  const transport = transportOverride ?? new StdioServerTransport();
  await server.connect(transport);
  return {
    mode: 'stdio',
    close: async () => {
      await server.close();
    },
  };
}

function buildStreamableHttpOptions(
  config: RuntimeConfig,
  auth: HttpAuthConfig,
  handlers: Record<string, ToolHandlerFn>
) {
  return {
    auth,
    serverOptions: {
      inventory: config.inventory,
      toolsetProfile: config.toolsetProfile,
      allowWrites: config.allowWrites,
      handlers,
    },
    ...(auth.jwtIssuer ? { authorizationServers: [auth.jwtIssuer] } : {}),
    ...(config.httpAllowedHosts ? { allowedHosts: config.httpAllowedHosts } : {}),
    ...(config.httpAllowedClientCidrs ? { allowedClientCidrs: config.httpAllowedClientCidrs } : {}),
  };
}

async function startHttpRuntime(
  config: RuntimeConfig,
  handlers: Record<string, ToolHandlerFn>
): Promise<RunningMcpRuntime> {
  if (config.httpAuth === undefined) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      'HTTP transport requires PROXMOX_HTTP_TOKEN, PROXMOX_RBAC_TOKENS_FILE, or PROXMOX_JWT_PUBLIC_KEY_FILE.',
      EXIT_GUARDRAIL
    );
  }
  const httpServer = createStreamableHttpServer(
    buildStreamableHttpOptions(config, config.httpAuth, handlers)
  );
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
    close: () =>
      new Promise<void>((resolve, reject) => {
        httpServer.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}

export async function startMcpRuntime(options: StartRuntimeOptions): Promise<RunningMcpRuntime> {
  const handlers = createFullRuntimeHandlers(options.config, options.deps);
  if (options.mode === 'http') {
    return startHttpRuntime(options.config, handlers);
  }
  return startStdioRuntime(options.config, handlers, options.stdioTransport);
}
