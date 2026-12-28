// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { FleetInventory, FleetTarget } from './config/inventory.js';
import {
  ToolOutputEnvelopeSchema,
  buildValidatedToolResult,
  type McpDualToolResult,
  type ToolOutputEnvelope,
} from './mcp/outputEnvelope.js';
import {
  getToolInputSchema,
  selectAuthorizedTools,
  type ToolDescriptor,
} from './mcp/toolCatalog.js';
import type { ElicitApprovalFn } from './proxmox/safeMode.js';
import { ProxmoxSecurityError } from './security/errors.js';
import type { ScopedPrincipal, ToolsetProfileName } from './security/rbac.js';
import { redactString } from './security/redactor.js';
import { PACKAGE_VERSION } from './version.js';

export type ToolHandlerFn = (
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext
) => Promise<ToolOutputEnvelope> | ToolOutputEnvelope;

export interface ProxmoxServerOptions {
  readonly inventory?: FleetInventory;
  readonly toolsetProfile?: ToolsetProfileName;
  readonly allowWrites?: boolean;
  readonly principal?: ScopedPrincipal;
  readonly handlers?: Readonly<Record<string, ToolHandlerFn>>;
  readonly elicitApprovalOverride?: ElicitApprovalFn;
}

export interface ProxmoxServerContext {
  readonly inventory: FleetInventory;
  readonly toolsetProfile: ToolsetProfileName;
  readonly allowWrites: boolean;
  readonly principal?: ScopedPrincipal;
  readonly elicitApproval?: ElicitApprovalFn | undefined;
}

function sanitizeTargetSummary(target: FleetTarget): Record<string, unknown> {
  return {
    id: target.id,
    name: target.name,
    kind: target.kind,
    host: target.host,
    port: target.port,
    token_id: target.tokenId,
    token_secret_env: target.tokenSecretEnv,
  };
}

function handleListTargets(ctx: ProxmoxServerContext): ToolOutputEnvelope {
  const targets = ctx.inventory.targets.map(sanitizeTargetSummary);
  return {
    ok: true,
    tool: 'proxmox_list_targets',
    status: 'OK',
    summary: `Listed ${targets.length} configured Proxmox target(s).`,
    data: { count: targets.length, targets },
    warnings: [],
  };
}

function buildMutationBlockedEnvelope(toolName: string): ToolOutputEnvelope {
  return {
    ok: false,
    tool: toolName,
    status: 'WRITES_DISABLED',
    summary: `Tool '${toolName}' is locked because PROXMOX_ALLOW_WRITES is false (pass dry_run=true to preview).`,
    data: { allow_writes: false, locked: true },
    warnings: [
      'Enable PROXMOX_ALLOW_WRITES=true, per-target allow_writes=true, and proxmox:mutate scope to execute live mutations.',
    ],
  };
}

function buildNotConfiguredEnvelope(toolName: string): ToolOutputEnvelope {
  return {
    ok: false,
    tool: toolName,
    status: 'NOT_CONFIGURED',
    summary: `Handler for '${toolName}' is registered in schema-only mode without a live target client.`,
    data: { tool: toolName },
    warnings: [],
  };
}

function buildRedactedErrorEnvelope(toolName: string, err: unknown): ToolOutputEnvelope {
  const rawMessage = err instanceof Error ? err.message : String(err);
  const code = err instanceof ProxmoxSecurityError ? err.code : 'INTERNAL_ERROR';
  const redacted = redactString(rawMessage).slice(0, 300).trim();
  const summary = redacted !== '' ? redacted : `Tool '${toolName}' failed (${code}).`;
  return {
    ok: false,
    tool: toolName,
    status: 'ERROR',
    summary,
    data: { code },
    warnings: [],
  };
}

const DEFAULT_DRY_RUN_TOOLS: ReadonlySet<string> = new Set([
  'proxmox_provision_guest',
  'proxmox_manage_snapshot',
  'proxmox_trigger_backup_or_verify',
  'proxmox_live_migrate_workload',
]);

function isExplicitOrDefaultDryRun(toolName: string, args: Record<string, unknown>): boolean {
  if (args.dry_run === true) {
    return true;
  }
  return DEFAULT_DRY_RUN_TOOLS.has(toolName) && args.dry_run !== false;
}

function isSemaphoreCheckMode(args: Record<string, unknown>): boolean {
  const params = args.params as Record<string, unknown> | undefined;
  return args.dry_run !== false && params?.mode !== 'apply';
}

function isDryRunPreviewAllowed(tool: ToolDescriptor, args: Record<string, unknown>): boolean {
  if (tool.name === 'proxmox_apply_planned_change') {
    return false;
  }
  if (isExplicitOrDefaultDryRun(tool.name, args)) {
    return true;
  }
  return tool.name === 'proxmox_semaphore_run_template' && isSemaphoreCheckMode(args);
}

async function executeToolHandler(
  tool: ToolDescriptor,
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  customHandler?: ToolHandlerFn
): Promise<ToolOutputEnvelope> {
  if (customHandler !== undefined) {
    return customHandler(args, ctx);
  }
  return tool.name === 'proxmox_list_targets'
    ? handleListTargets(ctx)
    : buildNotConfiguredEnvelope(tool.name);
}

async function invokeToolSafely(
  tool: ToolDescriptor,
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  customHandler?: ToolHandlerFn
): Promise<McpDualToolResult> {
  if (tool.isMutation && !ctx.allowWrites && !isDryRunPreviewAllowed(tool, args)) {
    return buildValidatedToolResult(buildMutationBlockedEnvelope(tool.name));
  }
  try {
    return buildValidatedToolResult(await executeToolHandler(tool, args, ctx, customHandler));
  } catch (err) {
    return buildValidatedToolResult(buildRedactedErrorEnvelope(tool.name, err));
  }
}

function createSdkElicitAdapter(server: McpServer): ElicitApprovalFn | undefined {
  const capabilities = server.server.getClientCapabilities();
  if (capabilities?.elicitation === undefined) {
    return undefined;
  }
  return async (message: string): Promise<boolean> => {
    const response = await server.server.elicitInput({
      message,
      requestedSchema: {
        type: 'object',
        properties: {
          confirm: {
            type: 'boolean',
            title: 'Confirm Safe Mode Mutation',
            description: 'Approve executing this signed Proxmox remediation plan.',
          },
        },
        required: ['confirm'],
      },
    });
    return response.action === 'accept' && response.content?.confirm === true;
  };
}

function attachElicitCapability(
  base: ProxmoxServerContext,
  options: ProxmoxServerOptions,
  server: McpServer
): ProxmoxServerContext {
  if (options.elicitApprovalOverride !== undefined) {
    return { ...base, elicitApproval: options.elicitApprovalOverride };
  }
  return {
    ...base,
    get elicitApproval(): ElicitApprovalFn | undefined {
      return createSdkElicitAdapter(server);
    },
  };
}

function buildServerContext(
  options: ProxmoxServerOptions,
  server: McpServer
): ProxmoxServerContext {
  const base: ProxmoxServerContext = {
    inventory: options.inventory ?? { targets: Object.freeze([]) },
    toolsetProfile: options.toolsetProfile ?? 'full',
    allowWrites: options.allowWrites ?? false,
    ...(options.principal ? { principal: options.principal } : {}),
  };
  return attachElicitCapability(base, options, server);
}

function registerAuthorizedTools(
  server: McpServer,
  ctx: ProxmoxServerContext,
  handlers: Readonly<Record<string, ToolHandlerFn>> | undefined
): void {
  const selectionCtx = ctx.principal
    ? { serverProfile: ctx.toolsetProfile, principal: ctx.principal }
    : { serverProfile: ctx.toolsetProfile };
  for (const tool of selectAuthorizedTools(selectionCtx)) {
    const custom = handlers?.[tool.name];
    server.registerTool(
      tool.name,
      {
        title: tool.title,
        description: tool.description,
        inputSchema: getToolInputSchema(tool.name),
        outputSchema: ToolOutputEnvelopeSchema,
        annotations: tool.annotations,
      },
      async (args) => invokeToolSafely(tool, args as Record<string, unknown>, ctx, custom)
    );
  }
}

export function createProxmoxMcpServer(options: ProxmoxServerOptions = {}): McpServer {
  const server = new McpServer({
    name: '@sinfallas/mcp-proxmox-rest',
    version: PACKAGE_VERSION,
  });
  const ctx = buildServerContext(options, server);
  registerAuthorizedTools(server, ctx, options.handlers);
  return server;
}
