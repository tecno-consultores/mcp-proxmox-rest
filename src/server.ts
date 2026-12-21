// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { PACKAGE_VERSION } from './version.js';
import type { FleetInventory, FleetTarget } from './config/inventory.js';
import {
  ToolOutputEnvelopeSchema,
  buildValidatedToolResult,
  type McpDualToolResult,
  type ToolOutputEnvelope,
} from './mcp/outputEnvelope.js';
import { selectAuthorizedTools, type ToolDescriptor } from './mcp/toolCatalog.js';
import type { ScopedPrincipal, ToolsetProfileName } from './security/rbac.js';

export type ToolHandlerFn = (
  args: Record<string, unknown>,
  context: ProxmoxServerContext
) => Promise<ToolOutputEnvelope> | ToolOutputEnvelope;

export interface ProxmoxServerOptions {
  readonly inventory?: FleetInventory;
  readonly toolsetProfile?: ToolsetProfileName;
  readonly allowWrites?: boolean;
  readonly principal?: ScopedPrincipal;
  readonly handlers?: Readonly<Record<string, ToolHandlerFn>>;
}

export interface ProxmoxServerContext {
  readonly inventory: FleetInventory;
  readonly toolsetProfile: ToolsetProfileName;
  readonly allowWrites: boolean;
  readonly principal?: ScopedPrincipal;
}

const GenericToolInputShape = {
  target_id: z.string().min(1).max(64).optional(),
  dry_run: z.boolean().optional(),
  limit: z.number().int().min(1).max(100).optional(),
  offset: z.number().int().min(0).optional(),
  query: z.string().min(1).max(256).optional(),
  doc_path_or_url: z.string().min(1).max(512).optional(),
  product: z.enum(['all', 'pve', 'pbs']).optional(),
  kind: z.enum(['all', 'api', 'guide']).optional(),
  method: z.enum(['GET', 'POST', 'PUT', 'DELETE']).optional(),
  max_results: z.number().int().min(1).max(10).optional(),
  max_characters: z.number().int().min(256).max(32_000).optional(),
  params: z.record(z.string(), z.unknown()).optional(),
};

function sanitizeTargetSummary(target: FleetTarget): Record<string, unknown> {
  return {
    id: target.id,
    name: target.name,
    kind: target.kind,
    host: target.host,
    port: target.port,
    token_id: target.tokenId,
    token_secret_env: target.tokenSecretEnv,
    allow_writes: target.allowWrites,
    tags: [...target.tags],
    tls_pinned: target.tlsFingerprintSha256 !== undefined,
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
    summary: `Mutation tool '${toolName}' blocked fail-closed (PROXMOX_ALLOW_WRITES=false).`,
    data: { allow_writes: false },
    warnings: [
      'Enable PROXMOX_ALLOW_WRITES=true, per-target allow_writes=true, and proxmox:mutate scope.',
    ],
  };
}

function buildNotConfiguredEnvelope(toolName: string): ToolOutputEnvelope {
  return {
    ok: false,
    tool: toolName,
    status: 'NOT_CONFIGURED',
    summary: `Tool '${toolName}' handler is not wired in this runtime context.`,
    data: {},
    warnings: [],
  };
}

async function invokeToolSafely(
  tool: ToolDescriptor,
  args: Record<string, unknown>,
  ctx: ProxmoxServerContext,
  customHandler?: ToolHandlerFn
): Promise<McpDualToolResult> {
  if (tool.isMutation && !ctx.allowWrites) {
    return buildValidatedToolResult(buildMutationBlockedEnvelope(tool.name));
  }
  if (customHandler !== undefined) {
    const out = await customHandler(args, ctx);
    return buildValidatedToolResult(out);
  }
  if (tool.name === 'proxmox_list_targets') {
    return buildValidatedToolResult(handleListTargets(ctx));
  }
  return buildValidatedToolResult(buildNotConfiguredEnvelope(tool.name));
}

function buildServerContext(options: ProxmoxServerOptions): ProxmoxServerContext {
  const base: ProxmoxServerContext = {
    inventory: options.inventory ?? { targets: Object.freeze([]) },
    toolsetProfile: options.toolsetProfile ?? 'full',
    allowWrites: options.allowWrites ?? false,
  };
  return options.principal ? { ...base, principal: options.principal } : base;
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
        inputSchema: GenericToolInputShape,
        outputSchema: ToolOutputEnvelopeSchema,
        annotations: tool.annotations,
      },
      async (args) => invokeToolSafely(tool, args, ctx, custom)
    );
  }
}

export function createProxmoxMcpServer(options: ProxmoxServerOptions = {}): McpServer {
  const ctx = buildServerContext(options);
  const server = new McpServer({
    name: '@sinfallas/mcp-proxmox-rest',
    version: PACKAGE_VERSION,
  });
  registerAuthorizedTools(server, ctx, options.handlers);
  return server;
}
