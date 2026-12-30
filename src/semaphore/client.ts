// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { Agent, fetch as undiciFetch, type Dispatcher } from 'undici';
import { EXIT_GUARDRAIL, EXIT_TRANSPORT, ProxmoxSecurityError } from '../security/errors.js';
import { createPinnedIpAgent, readStreamBounded } from '../security/externalFetch.js';
import { readSecureFileUtf8Sync } from '../security/fileGuard.js';
import { redactString } from '../security/redactor.js';
import {
  assertTargetDnsAllowed,
  validateTargetUrl,
  type TargetDnsLookupFn,
  type TargetUrlPolicy,
} from '../security/ssrfGuard.js';

export interface SemaphoreTemplate {
  readonly id: number;
  readonly name: string;
  readonly playbook: string;
}

export interface SemaphoreDispatchRequest {
  readonly templateId: number;
  readonly mode: 'check' | 'apply';
  readonly dryRunTaskId?: number;
  readonly message?: string;
}

export interface SemaphoreTaskReceipt {
  readonly taskId: number;
  readonly templateId: number;
  readonly mode: 'check' | 'apply';
  readonly status: string;
}

export interface SemaphoreFetchResponse {
  readonly status: number;
  readonly ok: boolean;
  readonly body?: ReadableStream<Uint8Array> | null;
  readonly text: () => Promise<string>;
}

export type SemaphoreFetchFn = (
  url: string,
  init: {
    readonly method: string;
    readonly headers: Readonly<Record<string, string>>;
    readonly redirect?: 'error';
    readonly body?: string;
    readonly signal: AbortSignal;
    readonly dispatcher?: Dispatcher;
  }
) => Promise<SemaphoreFetchResponse>;

export interface SemaphoreClientConfig {
  readonly baseUrl: string;
  readonly apiToken: string;
  readonly projectId: number;
  readonly allowedTemplateIds: readonly number[];
  readonly urlPolicy?: TargetUrlPolicy;
  readonly tlsCaFile?: string;
  readonly timeoutMs?: number;
  readonly nowMs?: () => number;
  readonly fetchFn?: SemaphoreFetchFn;
  readonly dnsLookupFn?: TargetDnsLookupFn;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MAX_SEMAPHORE_BYTES = 4 * 1024 * 1024;
const DRY_RUN_MAX_AGE_MS = 15 * 60_000;
const MAX_CONSUMED_DRY_RUN_TASKS = 1024;

function defaultSemaphoreFetch(
  url: string,
  init: Parameters<SemaphoreFetchFn>[1]
): Promise<SemaphoreFetchResponse> {
  return undiciFetch(url, init);
}

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return value.slice(0, end);
}

function loadOptionalCaPem(tlsCaFile?: string): string | undefined {
  if (tlsCaFile === undefined || tlsCaFile.trim() === '') {
    return undefined;
  }
  return readSecureFileUtf8Sync(tlsCaFile);
}

function buildSemaphoreDispatcher(caPem?: string): Agent | undefined {
  if (caPem === undefined) {
    return undefined;
  }
  return new Agent({
    connect: {
      minVersion: 'TLSv1.2',
      rejectUnauthorized: true,
      ca: caPem,
    },
  });
}

async function readSemaphoreBodyBounded(
  res: SemaphoreFetchResponse,
  controller: AbortController
): Promise<string> {
  if (res.body !== undefined && res.body !== null) {
    return readStreamBounded(res.body, MAX_SEMAPHORE_BYTES, controller);
  }
  const text = await res.text();
  if (Buffer.byteLength(text, 'utf8') > MAX_SEMAPHORE_BYTES) {
    throw new ProxmoxSecurityError(
      'RESPONSE_TOO_LARGE',
      'Semaphore JSON response exceeded maximum size (4 MiB).',
      EXIT_GUARDRAIL
    );
  }
  return text;
}

function parseSemaphoreJson(text: string, status: number): unknown {
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new ProxmoxSecurityError(
      'TRANSPORT_ERROR',
      `Semaphore returned non-JSON body (HTTP ${status}): ${redactString(text).slice(0, 200)}`,
      EXIT_TRANSPORT
    );
  }
}

function toRedactedSemaphoreError(err: unknown): ProxmoxSecurityError {
  if (err instanceof ProxmoxSecurityError) {
    return err;
  }
  const msg = err instanceof Error ? err.message : String(err);
  return new ProxmoxSecurityError(
    'TRANSPORT_ERROR',
    `Semaphore error: ${redactString(msg)}`,
    EXIT_TRANSPORT
  );
}

function resolveTaskTimestamp(task: { end?: string; created?: string }): string {
  const endTs = typeof task.end === 'string' ? task.end.trim() : '';
  if (endTs !== '') {
    return endTs;
  }
  return typeof task.created === 'string' ? task.created.trim() : '';
}

function isTaskTooOld(task: { end?: string; created?: string }, nowMs: number): boolean {
  const rawTs = resolveTaskTimestamp(task);
  if (rawTs === '') {
    return true;
  }
  const parsedMs = Date.parse(rawTs);
  return !Number.isFinite(parsedMs) || nowMs - parsedMs > DRY_RUN_MAX_AGE_MS;
}

function isTaskDryRunReceipt(task: { dry_run?: boolean; params?: { dry_run?: boolean } }): boolean {
  return task.params?.dry_run === true || task.dry_run === true;
}

function assertValidDryRunTaskId(dryRunTaskId: number): void {
  if (!Number.isSafeInteger(dryRunTaskId) || dryRunTaskId <= 0) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      `Invalid Semaphore dry_run_task_id '${String(dryRunTaskId)}'; expected positive integer.`,
      EXIT_GUARDRAIL
    );
  }
}

function hasNonEmptyStrings(values?: readonly string[]): values is readonly string[] {
  return values !== undefined && values.length > 0;
}

function buildSyncSemaphorePolicy(urlPolicy?: TargetUrlPolicy): TargetUrlPolicy | undefined {
  if (urlPolicy === undefined || !hasNonEmptyStrings(urlPolicy.allowedCidrs)) {
    return urlPolicy;
  }
  return {
    offlineMode: Boolean(urlPolicy.offlineMode),
    isExternalFeed: Boolean(urlPolicy.isExternalFeed),
    ...(hasNonEmptyStrings(urlPolicy.allowedHosts) ? { allowedHosts: urlPolicy.allowedHosts } : {}),
  };
}

export class SemaphoreRestClient {
  private readonly baseUrl: string;
  private readonly parsedUrl: URL;
  private readonly urlPolicy: TargetUrlPolicy | undefined;
  private readonly apiToken: string;
  private readonly projectId: number;
  private readonly allowedIds: ReadonlySet<number>;
  private readonly timeoutMs: number;
  private readonly nowMs: () => number;
  private readonly fetchFn: SemaphoreFetchFn;
  private readonly usesDefaultFetch: boolean;
  private readonly dnsLookupFn: TargetDnsLookupFn | undefined;
  private readonly caPem: string | undefined;
  private readonly dispatcher: Agent | undefined;
  private readonly consumedDryRunTasks = new Map<number, number>();
  private readonly inFlightDryRunTasks = new Set<number>();

  public constructor(config: SemaphoreClientConfig) {
    const parsed = validateTargetUrl(config.baseUrl, buildSyncSemaphorePolicy(config.urlPolicy));
    this.baseUrl = `${parsed.origin}${stripTrailingSlashes(parsed.pathname)}`;
    this.parsedUrl = parsed;
    this.urlPolicy = config.urlPolicy;
    this.apiToken = config.apiToken;
    this.projectId = config.projectId;
    this.allowedIds = new Set(config.allowedTemplateIds);
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.nowMs = config.nowMs ?? (() => Date.now());
    this.usesDefaultFetch = config.fetchFn === undefined;
    this.fetchFn = config.fetchFn ?? defaultSemaphoreFetch;
    this.dnsLookupFn = config.dnsLookupFn;
    this.caPem = loadOptionalCaPem(config.tlsCaFile);
    this.dispatcher = buildSemaphoreDispatcher(this.caPem);
  }

  public async close(): Promise<void> {
    if (this.dispatcher !== undefined) {
      await this.dispatcher.close();
    }
  }

  public async listAllowlistedTemplates(): Promise<readonly SemaphoreTemplate[]> {
    const url = `${this.baseUrl}/api/project/${this.projectId}/templates`;
    const data = await this.requestJson('GET', url);
    const list = Array.isArray(data) ? (data as SemaphoreTemplate[]) : [];
    return list.filter((tpl) => this.allowedIds.has(tpl.id));
  }

  private assertDispatchAllowed(req: SemaphoreDispatchRequest): void {
    if (!this.allowedIds.has(req.templateId)) {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        `Semaphore template ID ${req.templateId} is outside SEMAPHORE_ALLOWED_TEMPLATE_IDS.`,
        EXIT_GUARDRAIL
      );
    }
    if (req.mode === 'apply' && req.dryRunTaskId === undefined) {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        'Semaphore live apply requires a prior --check dry_run_task_id receipt.',
        EXIT_GUARDRAIL
      );
    }
  }

  private assertDryRunUnused(dryRunTaskId: number): void {
    const now = this.nowMs();
    for (const [id, exp] of this.consumedDryRunTasks.entries()) {
      if (exp < now) {
        this.consumedDryRunTasks.delete(id);
      }
    }
    if (this.consumedDryRunTasks.has(dryRunTaskId) || this.inFlightDryRunTasks.has(dryRunTaskId)) {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        `Semaphore dry_run_task_id ${dryRunTaskId} was already consumed (single-use).`,
        EXIT_GUARDRAIL
      );
    }
  }

  private recordConsumedDryRun(dryRunTaskId: number, expiresAtMs: number): void {
    if (this.consumedDryRunTasks.size >= MAX_CONSUMED_DRY_RUN_TASKS) {
      const oldest = this.consumedDryRunTasks.keys().next().value;
      if (oldest !== undefined) {
        this.consumedDryRunTasks.delete(oldest);
      }
    }
    this.consumedDryRunTasks.set(dryRunTaskId, expiresAtMs);
  }

  private async assertVerifiedDryRunTask(templateId: number, dryRunTaskId: number): Promise<void> {
    assertValidDryRunTaskId(dryRunTaskId);
    this.assertDryRunUnused(dryRunTaskId);
    this.inFlightDryRunTasks.add(dryRunTaskId);
    try {
      const url = `${this.baseUrl}/api/project/${this.projectId}/tasks/${dryRunTaskId}`;
      const task = (await this.requestJson('GET', url)) as {
        id?: number;
        template_id?: number;
        status?: string;
        dry_run?: boolean;
        params?: { dry_run?: boolean };
        created?: string;
        end?: string;
      };
      const valid =
        task.template_id === templateId &&
        task.status === 'success' &&
        isTaskDryRunReceipt(task) &&
        !isTaskTooOld(task, this.nowMs());
      if (!valid) {
        throw new ProxmoxSecurityError(
          'PERMISSION_DENIED',
          `Semaphore dry_run_task_id ${dryRunTaskId} is not a fresh completed --check run for template ${templateId}.`,
          EXIT_GUARDRAIL
        );
      }
      this.recordConsumedDryRun(dryRunTaskId, this.nowMs() + DRY_RUN_MAX_AGE_MS);
    } finally {
      this.inFlightDryRunTasks.delete(dryRunTaskId);
    }
  }

  private async maybeVerifyDryRun(req: SemaphoreDispatchRequest): Promise<void> {
    if (req.mode === 'apply' && req.dryRunTaskId !== undefined) {
      await this.assertVerifiedDryRunTask(req.templateId, req.dryRunTaskId);
    }
  }

  public async dispatchTemplate(req: SemaphoreDispatchRequest): Promise<SemaphoreTaskReceipt> {
    this.assertDispatchAllowed(req);
    await this.maybeVerifyDryRun(req);
    const url = `${this.baseUrl}/api/project/${this.projectId}/tasks`;
    const isDryRun = req.mode === 'check';
    const body = JSON.stringify({
      template_id: req.templateId,
      dry_run: isDryRun,
      params: { dry_run: isDryRun },
      message: req.message ?? `mcp-proxmox-rest (${req.mode})`,
    });
    const created = (await this.requestJson('POST', url, body)) as { id?: number; status?: string };
    return {
      taskId: created.id ?? 0,
      templateId: req.templateId,
      mode: req.mode,
      status: created.status ?? 'waiting',
    };
  }

  private buildRequestInit(
    method: string,
    signal: AbortSignal,
    body?: string,
    activeDispatcher?: Dispatcher
  ): Parameters<SemaphoreFetchFn>[1] {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.apiToken}`,
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    };
    const dispatcher = activeDispatcher ?? this.dispatcher;
    return {
      method,
      headers,
      redirect: 'error',
      ...(body !== undefined ? { body } : {}),
      ...(dispatcher !== undefined ? { dispatcher } : {}),
      signal,
    };
  }

  private async resolvePinnedIpIfEnforced(): Promise<string | undefined> {
    if (this.urlPolicy === undefined) {
      return undefined;
    }
    const pinned = await assertTargetDnsAllowed(this.parsedUrl, this.urlPolicy, this.dnsLookupFn);
    return this.usesDefaultFetch ? pinned : undefined;
  }

  private async requestJson(method: string, url: string, body?: string): Promise<unknown> {
    const pinnedIp = await this.resolvePinnedIpIfEnforced();
    const pinnedAgent =
      pinnedIp !== undefined ? createPinnedIpAgent(pinnedIp, this.caPem) : undefined;
    const controller = new AbortController();
    const timer = setTimeout(
      () => controller.abort(new Error('Semaphore request timed out')),
      this.timeoutMs
    );
    try {
      const res = await this.fetchFn(
        url,
        this.buildRequestInit(method, controller.signal, body, pinnedAgent)
      );
      const text = await readSemaphoreBodyBounded(res, controller);
      if (!res.ok) {
        throw new ProxmoxSecurityError(
          'TRANSPORT_ERROR',
          `Semaphore HTTP ${res.status}: ${redactString(text).slice(0, 200)}`,
          EXIT_TRANSPORT
        );
      }
      return parseSemaphoreJson(text, res.status);
    } catch (err) {
      throw toRedactedSemaphoreError(err);
    } finally {
      clearTimeout(timer);
      if (pinnedAgent !== undefined) {
        void pinnedAgent.close().catch(() => undefined);
      }
    }
  }
}
