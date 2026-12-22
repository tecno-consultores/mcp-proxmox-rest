// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { EXIT_GUARDRAIL, EXIT_TRANSPORT, ProxmoxSecurityError } from '../security/errors.js';
import { redactString } from '../security/redactor.js';
import { validateTargetUrl, type TargetUrlPolicy } from '../security/ssrfGuard.js';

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
  }
) => Promise<SemaphoreFetchResponse>;

export interface SemaphoreClientConfig {
  readonly baseUrl: string;
  readonly apiToken: string;
  readonly projectId: number;
  readonly allowedTemplateIds: readonly number[];
  readonly urlPolicy?: TargetUrlPolicy;
  readonly timeoutMs?: number;
  readonly fetchFn?: SemaphoreFetchFn;
}

const DEFAULT_TIMEOUT_MS = 15_000;
/* v8 ignore next */
const DEFAULT_SEM_FETCH: SemaphoreFetchFn = (url, init) => fetch(url, init);

export class SemaphoreRestClient {
  private readonly origin: string;
  private readonly apiToken: string;
  private readonly projectId: number;
  private readonly allowedIds: ReadonlySet<number>;
  private readonly timeoutMs: number;
  private readonly fetchFn: SemaphoreFetchFn;

  public constructor(config: SemaphoreClientConfig) {
    const parsed = validateTargetUrl(config.baseUrl, config.urlPolicy);
    this.origin = parsed.origin;
    this.apiToken = config.apiToken;
    this.projectId = config.projectId;
    this.allowedIds = new Set(config.allowedTemplateIds);
    this.timeoutMs = config.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchFn = config.fetchFn ?? DEFAULT_SEM_FETCH;
  }

  public async listAllowlistedTemplates(): Promise<readonly SemaphoreTemplate[]> {
    const url = `${this.origin}/api/project/${this.projectId}/templates`;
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

  private async assertVerifiedDryRunTask(templateId: number, dryRunTaskId: number): Promise<void> {
    const url = `${this.origin}/api/project/${this.projectId}/tasks/${dryRunTaskId}`;
    const task = (await this.requestJson('GET', url)) as {
      id?: number;
      template_id?: number;
      status?: string;
      dry_run?: boolean;
    };
    const valid =
      task.template_id === templateId && task.status === 'success' && task.dry_run === true;
    if (!valid) {
      throw new ProxmoxSecurityError(
        'PERMISSION_DENIED',
        `Semaphore dry_run_task_id ${dryRunTaskId} is not a completed --check run for template ${templateId}.`,
        EXIT_GUARDRAIL
      );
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
    const url = `${this.origin}/api/project/${this.projectId}/tasks`;
    const body = JSON.stringify({
      template_id: req.templateId,
      dry_run: req.mode === 'check',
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

  private async requestJson(method: string, url: string, body?: string): Promise<unknown> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.apiToken}`,
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    };
    const res = await this.fetchFn(url, {
      method,
      headers,
      redirect: 'error',
      ...(body !== undefined ? { body } : {}),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    const text = await res.text();
    if (!res.ok) {
      throw new ProxmoxSecurityError(
        'TRANSPORT_ERROR',
        `Semaphore HTTP ${res.status}: ${redactString(text.slice(0, 200))}`,
        EXIT_TRANSPORT
      );
    }
    if (Buffer.byteLength(text, 'utf8') > 4 * 1024 * 1024) {
      throw new ProxmoxSecurityError(
        'TRANSPORT_ERROR',
        'Semaphore JSON response exceeded maximum size (4 MiB).',
        EXIT_TRANSPORT
      );
    }
    return JSON.parse(text) as unknown;
  }
}
