// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Tecno Consultores

import type { FleetTarget } from '../config/inventory.js';
import { collectLiveGuestBlueprintData } from '../proxmox/guestBlueprintCollector.js';
import type { TargetClientPool } from '../proxmox/liveCollector.js';
import { EXIT_CONFIG, EXIT_GUARDRAIL, ProxmoxSecurityError } from '../security/errors.js';
import { principalHasScope, type ScopedPrincipal } from '../security/rbac.js';
import type { ProxmoxServerContext, ToolHandlerFn } from '../server.js';
import {
  boundManifestForInlineResponse,
  buildCompactManifestSummary,
  buildManifestFromLiveCapture,
  resolveDefaultManifestDir,
  writeGuestManifest0600,
  type GuestBlueprintKind,
  type ManifestPurpose,
  type WorkloadMetadata,
} from '../services/guestBlueprint.js';
import { asRecord } from '../util/coerce.js';
import { resolveContextTarget } from './liveRoHandlers.js';
import type { ToolOutputEnvelope } from './outputEnvelope.js';

export interface BlueprintHandlerDeps {
  readonly clientPool: TargetClientPool;
  readonly manifestDir?: string;
  readonly nowMs?: () => number;
}

interface ParsedBlueprintRequest {
  readonly node: string;
  readonly kind: GuestBlueprintKind;
  readonly vmid: number;
  readonly purpose: ManifestPurpose;
  readonly writeFile: boolean;
  readonly inlineManifest: boolean;
  readonly manifestSubdir?: string;
  readonly filename?: string;
  readonly includeSshPublicKeys: boolean;
  readonly sanitizeNetwork: boolean;
  readonly rpoHours: number;
  readonly allowStateless: boolean;
  readonly workloadMetadata?: WorkloadMetadata;
}

function assertPveTarget(target: FleetTarget): void {
  if (target.kind !== 'pve') {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      `proxmox_export_guest_blueprint is permitted on 'pve' targets only (received '${target.kind}').`,
      EXIT_GUARDRAIL
    );
  }
}

function assertWriteFileScope(principal: ScopedPrincipal | undefined): void {
  const allowed =
    principal !== undefined &&
    (principalHasScope(principal, 'proxmox:audit') ||
      principalHasScope(principal, 'proxmox:mutate'));
  if (!allowed) {
    throw new ProxmoxSecurityError(
      'PERMISSION_DENIED',
      "Writing manifest files (write_file=true) requires 'proxmox:audit' or 'proxmox:mutate' scope.",
      EXIT_GUARDRAIL
    );
  }
}

function parseOptionalString(value: unknown): string | undefined {
  if (typeof value !== 'string') {
    return undefined;
  }
  const trimmed = value.trim();
  return trimmed !== '' ? trimmed : undefined;
}

function parseRequiredNode(value: unknown): string {
  const node = parseOptionalString(value);
  if (node === undefined) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      "Missing required parameter 'node'.",
      EXIT_CONFIG
    );
  }
  return node;
}

function parseRequiredKind(value: unknown): GuestBlueprintKind {
  if (value === 'qemu' || value === 'lxc') {
    return value;
  }
  throw new ProxmoxSecurityError(
    'INVALID_CONFIG',
    "Invalid or missing parameter 'kind' (expected 'qemu' or 'lxc').",
    EXIT_CONFIG
  );
}

function parseRequiredVmid(value: unknown): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < 100) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      "Invalid or missing parameter 'vmid' (expected integer >= 100).",
      EXIT_CONFIG
    );
  }
  return value;
}

function parsePurpose(value: unknown): ManifestPurpose {
  if (value === undefined) {
    return 'replica';
  }
  if (value === 'replica' || value === 'pre_delete' || value === 'audit') {
    return value;
  }
  throw new ProxmoxSecurityError(
    'INVALID_CONFIG',
    "Invalid parameter 'purpose' (expected 'replica', 'pre_delete', or 'audit').",
    EXIT_CONFIG
  );
}

function parseRpoHours(value: unknown): number {
  if (value === undefined) {
    return 24;
  }
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      "Invalid parameter 'rpo_hours' (expected positive finite number).",
      EXIT_CONFIG
    );
  }
  return value;
}

function pickDefinedStrings(
  rec: Record<string, unknown>,
  keys: readonly string[]
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of keys) {
    const val = parseOptionalString(rec[key]);
    if (val !== undefined) {
      out[key] = val;
    }
  }
  return out;
}

const WORKLOAD_META_KEYS: readonly string[] = Object.freeze([
  'role',
  'stack',
  'hostgrid_profile',
  'notes',
]);

function parseWorkloadMetadata(value: unknown): WorkloadMetadata | undefined {
  if (value === undefined || value === null || typeof value !== 'object') {
    return undefined;
  }
  return pickDefinedStrings(asRecord(value), WORKLOAD_META_KEYS);
}

function assertWriteFileFlagsAllowed(
  writeFile: boolean,
  manifestSubdir?: string,
  filename?: string
): void {
  if (!writeFile && (manifestSubdir !== undefined || filename !== undefined)) {
    throw new ProxmoxSecurityError(
      'INVALID_CONFIG',
      "'manifest_subdir' and 'filename' require write_file=true.",
      EXIT_CONFIG
    );
  }
}

function pickOptionalRequestExtras(
  manifestSubdir?: string,
  filename?: string,
  workloadMetadata?: WorkloadMetadata
): Pick<ParsedBlueprintRequest, 'manifestSubdir' | 'filename' | 'workloadMetadata'> {
  return {
    ...(manifestSubdir !== undefined ? { manifestSubdir } : {}),
    ...(filename !== undefined ? { filename } : {}),
    ...(workloadMetadata !== undefined ? { workloadMetadata } : {}),
  };
}

function parseBlueprintRequest(params: Record<string, unknown>): ParsedBlueprintRequest {
  const writeFile = params.write_file === true;
  const manifestSubdir = parseOptionalString(params.manifest_subdir);
  const filename = parseOptionalString(params.filename);
  assertWriteFileFlagsAllowed(writeFile, manifestSubdir, filename);
  return {
    node: parseRequiredNode(params.node),
    kind: parseRequiredKind(params.kind),
    vmid: parseRequiredVmid(params.vmid),
    purpose: parsePurpose(params.purpose),
    writeFile,
    inlineManifest: params.inline_manifest === true,
    includeSshPublicKeys: params.include_ssh_public_keys !== false,
    sanitizeNetwork: params.sanitize_network === true,
    rpoHours: parseRpoHours(params.rpo_hours),
    allowStateless: params.allow_stateless === true,
    ...pickOptionalRequestExtras(
      manifestSubdir,
      filename,
      parseWorkloadMetadata(params.workload_metadata)
    ),
  };
}

function buildWriteResponse(input: {
  readonly manifest: ReturnType<typeof buildManifestFromLiveCapture>;
  readonly req: ParsedBlueprintRequest;
  readonly baseDir: string;
  readonly nowMs: number;
  readonly warnings: readonly string[];
}): ToolOutputEnvelope {
  const { manifest, req, baseDir, nowMs, warnings } = input;
  const writeResult = writeGuestManifest0600(manifest, {
    baseDir,
    ...(req.manifestSubdir !== undefined ? { manifestSubdir: req.manifestSubdir } : {}),
    ...(req.filename !== undefined ? { filename: req.filename } : {}),
    nowMs,
  });
  const compact = buildCompactManifestSummary(manifest, writeResult);
  const data = req.inlineManifest
    ? { ...compact, manifest: boundManifestForInlineResponse(manifest) }
    : compact;
  return {
    ok: true,
    tool: 'proxmox_export_guest_blueprint',
    status: 'OK',
    summary: `Exported ${req.purpose} manifest for ${req.kind} ${req.vmid} on '${req.node}' to ${writeResult.manifestPath}.`,
    data,
    warnings: [...warnings],
  };
}

function buildCaptureOptions(req: ParsedBlueprintRequest, nowMs: number) {
  return {
    purpose: req.purpose,
    includeSshPublicKeys: req.includeSshPublicKeys,
    sanitizeNetwork: req.sanitizeNetwork,
    rpoHours: req.rpoHours,
    allowStateless: req.allowStateless,
    ...(req.workloadMetadata !== undefined ? { workloadMetadata: req.workloadMetadata } : {}),
    nowMs,
  };
}

function formatInlineBlueprintResponse(
  manifest: ReturnType<typeof buildManifestFromLiveCapture>,
  req: ParsedBlueprintRequest,
  warnings: readonly string[]
): ToolOutputEnvelope {
  return {
    ok: true,
    tool: 'proxmox_export_guest_blueprint',
    status: 'OK',
    summary: `Captured ${req.purpose} blueprint for ${req.kind} ${req.vmid} on '${req.node}' (in-memory JSON).`,
    data: { written: false, manifest: boundManifestForInlineResponse(manifest) },
    warnings: [...warnings],
  };
}

function collectManifestWarnings(
  bundleWarnings: readonly string[],
  manifest: ReturnType<typeof buildManifestFromLiveCapture>
): readonly string[] {
  const gateWarnings = manifest.decommission_gate ? manifest.decommission_gate.warnings : [];
  return [...bundleWarnings, ...gateWarnings];
}

export function createExportGuestBlueprintHandler(deps: BlueprintHandlerDeps): ToolHandlerFn {
  const manifestBaseDir = deps.manifestDir ?? resolveDefaultManifestDir();
  const resolveNow = deps.nowMs ?? Date.now;
  return async (args, ctx: ProxmoxServerContext) => {
    const target = resolveContextTarget(ctx, args);
    assertPveTarget(target);
    const req = parseBlueprintRequest(asRecord(args.params));
    if (req.writeFile) {
      assertWriteFileScope(ctx.principal);
    }
    const nowMs = resolveNow();
    const bundle = await collectLiveGuestBlueprintData({
      target,
      inventory: ctx.inventory,
      clientPool: deps.clientPool,
      node: req.node,
      kind: req.kind,
      vmid: req.vmid,
      nowMs,
    });
    const manifest = buildManifestFromLiveCapture(bundle, buildCaptureOptions(req, nowMs));
    const warnings = collectManifestWarnings(bundle.warnings, manifest);
    return req.writeFile
      ? buildWriteResponse({ manifest, req, baseDir: manifestBaseDir, nowMs, warnings })
      : formatInlineBlueprintResponse(manifest, req, warnings);
  };
}
